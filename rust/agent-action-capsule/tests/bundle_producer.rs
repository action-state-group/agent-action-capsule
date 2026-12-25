// SPDX-License-Identifier: BSD-3-Clause
//! The Evidence Bundle producer: `build_evidence_bundle` over a `ProofSource`
//! and `build_unproven_bundle`.
//!
//! Every produced Bundle is read back with `verify_bundle_strict`: a
//! range-proven Bundle of signed records is VALID, a producer-selected one
//! INCOMPLETE, and a one-byte change INVALID. Each refusal is checked by name.

use agent_action_capsule::bundle::{
    build_evidence_bundle, build_evidence_bundle_with_keys, build_unproven_bundle,
    build_unproven_bundle_with_keys, composed_digest, proof_source_from_cll, verify_bundle_strict,
    verify_bundle_strict_with_keys, verify_bundle_with_keys, verify_composed,
    verify_composed_with_keys, BuildError, BuildOptions, BundleOptions, CllProofSource,
    ComposedResult, InclusionProof, Interval, PayloadsMode, ProofSource, RangeProof, RecordSource,
    StoredRecord, StrictOptions, UnprovenOptions, COMPOSED_KIND,
};
use agent_action_capsule::canonical::{compute_capsule_id, jcs, json_digest};
use agent_action_capsule::cosekey::{self, Key, ThumbprintHash};
use agent_action_capsule::envelope::{AUTHORED, INVALID, UNCHECKED};
use base64::Engine as _;
use cll::checkpoint::{checkpoint_to_cose, verify_checkpoint_cose_offline, CheckpointRecord};
use cll::log::memory::MemoryStore;
use cll::log::{
    AppendInput, CheckpointState, CheckpointStateStore, Entry, EntrySource, EntryStore, ErrorCode,
    State, Timestamp,
};
use cll::mmr::{self, MemoryNodeStore, NodeReader};
use coset::{iana, CoseSign1Builder, HeaderBuilder, TaggedCborSerializable as _};
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::error::Error as _;
use std::fmt;

#[path = "support/mldsa.rs"]
mod mldsa;
use mldsa::mldsa_envelope;

const LOG_ID: &str = "log:producer-tests";
const TIMESTAMP: &str = "2026-10-19T00:00:00Z";
const ABSENT: &str = "abababababababababababababababababababababababababababababababab";
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

fn producer() -> SigningKey {
    SigningKey::from_bytes(&[0x0B; 32])
}

fn log_key() -> SigningKey {
    SigningKey::from_bytes(&[0x2C; 32])
}

fn producer_key_hex() -> String {
    hex::encode(producer().verifying_key().to_bytes())
}

#[derive(Default)]
struct CapsuleSpec<'a> {
    parent: Option<&'a str>,
    cites: &'a [&'a str],
    agent_input: Option<Value>,
}

fn capsule(action_id: &str, spec: CapsuleSpec) -> Value {
    let mut record = json!({
        "spec_version": "draft-mih-scitt-agent-action-capsule-04",
        "format_version": "4",
        "canonicalization_id": "jcs",
        "action_id": action_id,
        "action_type": "fyi",
        "operator": "ACME-CO",
        "developer": "agent@v1",
        "timestamp": TIMESTAMP,
        "assurance": {"effect_mode": "not_applicable", "attestation_mode": "self_attested", "ledger_mode": "standalone"},
        "disposition": {"verdict_class": "not_applicable", "decision": "report", "approver": "policy", "human_disposed": false},
    });
    let map = record.as_object_mut().unwrap();
    if let Some(parent) = spec.parent {
        map.insert(
            "chain".into(),
            json!({"parent_capsule_id": parent, "relation": "follows"}),
        );
    }
    if !spec.cites.is_empty() {
        let refs: Vec<Value> = spec
            .cites
            .iter()
            .map(|c| json!({"type": "agent-action-capsule", "digest_alg": "SHA-256", "digest": c}))
            .collect();
        map.insert("references".into(), Value::Array(refs));
    }
    if let Some(input) = spec.agent_input {
        map.insert(
            "model_attestation".into(),
            json!({"compute_attestation": {"agent_input_digest": json_digest(&input).unwrap()}}),
        );
    }
    let id = compute_capsule_id(map).unwrap();
    map.insert("capsule_id".into(), json!(id));
    record
}

fn cid(record: &Value) -> String {
    record["capsule_id"].as_str().unwrap().to_string()
}

/// A Producer Envelope: COSE_Sign1 over the raw Capsule ID, signed by
/// `producer()`.
fn envelope(capsule_id: &str) -> Vec<u8> {
    let key = producer();
    let protected = HeaderBuilder::new()
        .algorithm(iana::Algorithm::EdDSA)
        .content_type("application/agent-action-capsule-id".to_string())
        .key_id(key.verifying_key().to_bytes().to_vec())
        .build();
    CoseSign1Builder::new()
        .protected(protected)
        .payload(hex::decode(capsule_id).unwrap())
        .create_signature(b"", |tbs| key.sign(tbs).to_bytes().to_vec())
        .build()
        .to_tagged_vec()
        .unwrap()
}

#[derive(Debug)]
struct DiskError;

impl fmt::Display for DiskError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("disk")
    }
}

impl std::error::Error for DiskError {}

/// A record store: `get_record` returns capsule and envelope bytes, `None`
/// for a record it does not hold, and fails when `broken`.
#[derive(Default)]
struct Records {
    held: HashMap<String, StoredRecord>,
    broken: bool,
}

impl Records {
    fn put(&mut self, record: &Value, signed: bool) {
        let id = cid(record);
        let producer_envelope = if signed { envelope(&id) } else { Vec::new() };
        self.held.insert(
            id,
            StoredRecord {
                capsule: jcs(record).unwrap(),
                producer_envelope,
            },
        );
    }
}

impl RecordSource for Records {
    type Error = DiskError;

    fn get_record(&self, id: &str) -> Result<Option<StoredRecord>, DiskError> {
        if self.broken {
            return Err(DiskError);
        }
        Ok(self.held.get(id).cloned())
    }
}

/// A CLL memory backend holding `leaves` (hex values), checkpointed after the
/// first `checkpoint_after` leaves (all when `None`).
fn make_backend(leaves: &[String], checkpoint_after: Option<usize>) -> MemoryStore {
    let backend = MemoryStore::new();
    for value in leaves {
        backend
            .append(&AppendInput {
                value: hex::decode(value).unwrap(),
                appended_at: appended_at(),
            })
            .unwrap();
    }
    let covered = checkpoint_after.unwrap_or(leaves.len());
    backend
        .commit_cll(0, None, &signed_state(&leaves[..covered]))
        .unwrap();
    backend
}

fn appended_at() -> Timestamp {
    Timestamp::from_unix_millis(1_792_368_000_000)
}

/// The MMR leaf of `entry` at node `index`, computed from Bundle -05's table
/// and not by the library.
fn bundle_leaf(format: &str, index: u64, entry: &[u8; 32]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update([0]);
    if format == "mmr-profile-01" {
        hash.update((index + 1).to_be_bytes());
        hash.update(Sha256::digest([]));
    }
    hash.update(entry);
    hash.finalize().into()
}

/// The CLL state of an MMR over `leaves` (hex values), with a signed COSE
/// checkpoint at its size.
fn signed_state(leaves: &[String]) -> State {
    signed_state_in("cll-02", leaves)
}

fn signed_state_in(format: &str, leaves: &[String]) -> State {
    let mut nodes = MemoryNodeStore::new();
    let covered = leaves.len();
    for value in leaves {
        let raw: [u8; 32] = hex::decode(value).unwrap().try_into().unwrap();
        let leaf = bundle_leaf(format, nodes.size(), &raw);
        mmr::add_leaf(&mut nodes, leaf).unwrap();
    }
    let size = nodes.size();
    let peak_hashes: Vec<mmr::Hash> = mmr::peaks(size)
        .unwrap()
        .into_iter()
        .map(|p| nodes.node(p))
        .collect();
    let key = log_key();
    let cp = CheckpointRecord {
        v: 1,
        kind: "mmr_checkpoint".into(),
        log_id: LOG_ID.into(),
        mmr_size: size,
        root: hex::encode(mmr::root_from_peaks(&peak_hashes)),
        prev_size: 0,
        prev_root: String::new(),
        key_id: hex::encode(key.verifying_key().to_bytes()),
        timestamp: TIMESTAMP.into(),
        signature: String::new(),
        witnesses: Vec::new(),
    };
    let cose = checkpoint_to_cose(&cp, &key, &peak_hashes, None, None, None).unwrap();
    State {
        size,
        nodes: (0..size).map(|i| nodes.node(i).to_vec()).collect(),
        indexed_seq: covered as u64,
        checkpoint: Some(CheckpointState {
            bytes: cose,
            size,
            indexed_seq: covered as u64,
            peaks: peak_hashes.iter().map(|p| p.to_vec()).collect(),
        }),
        // The rest is the default: no pending append, no witnesses and, from
        // checkpointed-local-log's `hash` field on, the default sha256 log hash.
        // Naming every field would not build against both that and 0.13.0.
        ..State::default()
    }
}

fn make_log(
    leaves: &[String],
    records: Records,
    checkpoint_after: Option<usize>,
) -> CllProofSource<Records> {
    proof_source_from_cll(&make_backend(leaves, checkpoint_after), records).unwrap()
}

/// A Bundle over five entries of a log in `format`: from the third entry on, a
/// leaf's MMR position is not its `seq`.
fn leaf_bundle(format: &str, interval: Interval, depth: u64) -> Value {
    let mut records = Records::default();
    let backend = MemoryStore::new();
    let mut leaves: Vec<String> = Vec::new();
    let mut root = Value::Null;
    for i in 0..5 {
        let spec = CapsuleSpec {
            parent: leaves.last().map(String::as_str),
            ..Default::default()
        };
        root = capsule(&format!("r{i}"), spec);
        records.put(&root, true);
        leaves.push(cid(&root));
        backend
            .append(&AppendInput {
                value: hex::decode(cid(&root)).unwrap(),
                appended_at: appended_at(),
            })
            .unwrap();
    }
    backend
        .commit_cll(0, None, &signed_state_in(format, &leaves))
        .unwrap();
    let source = proof_source_from_cll(&backend, records).unwrap();
    let mut opts = options(&root, interval);
    opts.closure_depth = depth;
    build_evidence_bundle(&source, &opts).unwrap()
}

#[test]
fn the_certificate_names_the_leaf_and_a_verifier_computes_only_that_one() {
    let (new, old) = ("mmr-profile-01", "cll-02");
    // The closure stops at the interval: a record below it cannot be carried.
    for (interval, depth) in [
        (Interval::From(1), 4),
        (Interval::From(2), 3),
        (Interval::ProducerSelected, 4),
    ] {
        let ranged = matches!(interval, Interval::From(_));
        for format in [new, old] {
            let built = leaf_bundle(format, interval, depth);
            let status = |leaf: Option<Value>| {
                let mut bundle = built.clone();
                let certificate = bundle["completeness_certificate"].as_object_mut().unwrap();
                certificate.remove("leaf");
                if let Some(leaf) = leaf {
                    certificate.insert("leaf".into(), leaf);
                }
                let result = verify_bundle_strict(&bundle, &StrictOptions::default());
                let claim = |name: &str| {
                    let (_, claim) = result.claims.iter().find(|(n, _)| *n == name).unwrap();
                    (claim.status.clone(), claim.findings.clone())
                };
                (claim("interval_coverage"), claim("per_record_membership"))
            };
            let stated = built["completeness_certificate"].get("leaf").cloned();
            assert_eq!(stated, (format == new).then(|| json!(new)));
            let (interval_claim, membership) = status(stated);
            assert_eq!(membership.0, "pass");
            assert_eq!(interval_claim.0, if ranged { "pass" } else { "withheld" });
            let other = if format == new { old } else { new };
            assert_eq!(status(Some(json!(other))).1 .0, "fail");
            let absent = if format == new { "fail" } else { "pass" };
            assert_eq!(status(None).1 .0, absent);
            for value in [
                json!(null),
                json!(""),
                json!("MMR-PROFILE-01"),
                json!("cll-03"),
                json!(1),
                json!(true),
                json!([new]),
                json!({}),
            ] {
                let invalid = ("fail".to_string(), vec!["leaf_format_invalid".to_string()]);
                let (interval_claim, membership) = status(Some(value));
                assert_eq!(membership, invalid);
                if ranged {
                    assert_eq!(interval_claim, invalid);
                } else {
                    assert_eq!(interval_claim.0, "withheld");
                }
            }
        }
    }
}

fn verdict(bundle: &Value) -> &'static str {
    verify_bundle_strict(bundle, &StrictOptions::default()).verdict()
}

fn claims(bundle: &Value) -> BTreeMap<String, String> {
    verify_bundle_strict(bundle, &StrictOptions::default())
        .claims
        .into_iter()
        .map(|(name, claim)| (name.to_string(), claim.status))
        .collect()
}

fn record_ids(bundle: &Value) -> Vec<String> {
    bundle["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(cid)
        .collect()
}

/// Three signed records, each citing the one before; every leaf a record.
fn chain() -> (CllProofSource<Records>, Vec<Value>) {
    let mut records = Records::default();
    let a = capsule(
        "a",
        CapsuleSpec {
            agent_input: Some(json!({"step": 0})),
            ..Default::default()
        },
    );
    let b = capsule(
        "b",
        CapsuleSpec {
            parent: Some(&cid(&a)),
            ..Default::default()
        },
    );
    let c = capsule(
        "c",
        CapsuleSpec {
            parent: Some(&cid(&b)),
            ..Default::default()
        },
    );
    let caps = vec![a, b, c];
    for r in &caps {
        records.put(r, true);
    }
    let leaves: Vec<String> = caps.iter().map(cid).collect();
    (make_log(&leaves, records, None), caps)
}

fn options(root: &Value, interval: Interval) -> BuildOptions {
    BuildOptions::new(cid(root), interval)
}

#[track_caller]
fn refused(result: Result<Value, BuildError>, message: &str) -> BuildError {
    match result {
        Ok(_) => panic!("built a bundle; expected a refusal containing {message:?}"),
        Err(e) => {
            assert!(
                e.to_string().contains(message),
                "refusal {:?} does not contain {message:?}",
                e.to_string()
            );
            e
        }
    }
}

// -- ML-DSA records -----------------------------------------------------------

/// A VALID one-record Bundle whose record carries a real ML-DSA producer
/// signature, and the key it verifies under. It builds the record unsigned and
/// attaches the signature after: `signature` and `key_id` are outside the
/// `capsule_id` preimage.
fn mldsa_bundle(alg: i64, seed: u8, hash: ThumbprintHash) -> (Value, cosekey::Key) {
    let record = capsule("mldsa", CapsuleSpec::default());
    let mut records = Records::default();
    records.put(&record, false);
    let source = make_log(&[cid(&record)], records, None);
    let mut bundle = build_evidence_bundle(&source, &options(&record, Interval::From(1))).unwrap();
    let (envelope, key, kid) = mldsa_envelope(alg, seed, hash, &cid(&record));
    bundle["records"][0]["signature"] = json!(hex::encode(envelope));
    bundle["records"][0]["key_id"] = json!(hex::encode(kid));
    (bundle, key)
}

#[test]
fn an_mldsa_record_verifies_in_a_strict_bundle_under_the_callers_key() {
    let options = StrictOptions::default();
    for (alg, seed, hash) in [
        (cosekey::ALG_MLDSA65, 1, ThumbprintHash::Sha256),
        (cosekey::ALG_MLDSA87, 2, ThumbprintHash::Sha256),
        (cosekey::ALG_MLDSA87, 3, ThumbprintHash::Sha384),
    ] {
        let (bundle, key) = mldsa_bundle(alg, seed, hash);
        let (_, other) = mldsa_bundle(alg, seed + 10, hash);
        let found = vec![format!(
            "producer_signature_invalid:{}",
            record_ids(&bundle)[0]
        )];

        let result =
            verify_bundle_strict_with_keys(&bundle, &options, &[other.clone(), key.clone()]);
        assert_eq!(result.records[0].signature, AUTHORED, "alg {alg}");
        assert_eq!(result.claim("signatures").unwrap().status, "pass");
        assert_eq!(result.verdict(), "VALID", "alg {alg}");

        // No keys, or only another signer's: no candidate matches the kid,
        // so the signature could not be checked (never a pass).
        let unchecked = vec![format!(
            "producer_signature_unchecked:{}",
            record_ids(&bundle)[0]
        )];
        for result in [
            verify_bundle_strict(&bundle, &options),
            verify_bundle_strict_with_keys(&bundle, &options, std::slice::from_ref(&other)),
        ] {
            assert_eq!(result.records[0].signature, UNCHECKED, "alg {alg}");
            let signatures = result.claim("signatures").unwrap();
            assert_eq!(signatures.status, "withheld");
            assert_eq!(signatures.findings, unchecked);
            assert_eq!(result.verdict(), "INCOMPLETE");
        }

        // The right key, a changed signature.
        let mut tampered = bundle.clone();
        let mut signature =
            hex::decode(tampered["records"][0]["signature"].as_str().unwrap()).unwrap();
        *signature.last_mut().unwrap() ^= 1;
        tampered["records"][0]["signature"] = json!(hex::encode(signature));
        let result = verify_bundle_strict_with_keys(&tampered, &options, &[key]);
        assert_eq!(result.records[0].signature, INVALID, "alg {alg}");
        assert_eq!(result.claim("signatures").unwrap().findings, found);
        assert_eq!(result.verdict(), "INVALID");
    }
}

#[test]
fn each_mldsa_record_selects_its_own_candidate_key() {
    let a = capsule("mldsa-a", CapsuleSpec::default());
    let b = capsule(
        "mldsa-b",
        CapsuleSpec {
            parent: Some(&cid(&a)),
            ..Default::default()
        },
    );
    let mut records = Records::default();
    records.put(&a, false);
    records.put(&b, false);
    let source = make_log(&[cid(&a), cid(&b)], records, None);
    let mut bundle = build_evidence_bundle(&source, &options(&b, Interval::From(1))).unwrap();
    let mut keys = Vec::new();
    for (index, (record, alg)) in [(&a, cosekey::ALG_MLDSA65), (&b, cosekey::ALG_MLDSA87)]
        .into_iter()
        .enumerate()
    {
        let seed = 20 + index as u8;
        let (envelope, key, kid) = mldsa_envelope(alg, seed, ThumbprintHash::Sha256, &cid(record));
        assert_eq!(bundle["records"][index]["capsule_id"], record["capsule_id"]);
        bundle["records"][index]["signature"] = json!(hex::encode(envelope));
        bundle["records"][index]["key_id"] = json!(hex::encode(kid));
        keys.push(key);
    }
    let strict = StrictOptions::default();
    let both = verify_bundle_strict_with_keys(&bundle, &strict, &keys);
    assert_eq!(both.verdict(), "VALID");
    let first_only = verify_bundle_strict_with_keys(&bundle, &strict, &keys[..1]);
    assert_eq!(
        first_only.claim("signatures").unwrap().findings,
        [format!("producer_signature_unchecked:{}", cid(&b))]
    );
    assert_eq!(first_only.verdict(), "INCOMPLETE");
}

#[test]
fn the_builders_take_mldsa_candidate_keys() {
    for (alg, hash) in [
        (cosekey::ALG_MLDSA65, ThumbprintHash::Sha256),
        (cosekey::ALG_MLDSA87, ThumbprintHash::Sha384),
    ] {
        let record = capsule("mldsa", CapsuleSpec::default());
        let (envelope, key, kid) = mldsa_envelope(alg, 1, hash, &cid(&record));
        let (_, other, _) = mldsa_envelope(alg, 2, hash, &cid(&record));
        let source = || {
            let mut records = Records::default();
            records.held.insert(
                cid(&record),
                StoredRecord {
                    capsule: jcs(&record).unwrap(),
                    producer_envelope: envelope.clone(),
                },
            );
            make_log(&[cid(&record)], records, None)
        };
        let build = options(&record, Interval::From(1));
        let keys = std::slice::from_ref(&key);
        let bundle = build_evidence_bundle_with_keys(&source(), &build, keys).unwrap();
        // The log builder writes the named key into record-keys/v1, so a
        // reader needs no key of its own.
        let carried_keys = bundle["extensions"]["record-keys/v1"]["cose_keys"]
            .as_array()
            .unwrap();
        assert_eq!(carried_keys.len(), 1);
        let read = verify_bundle_strict(&bundle, &StrictOptions::default());
        assert_eq!(read.records[0].signature, AUTHORED, "alg {alg}");
        // The envelope's own kid, so a SHA-384 signer keeps SHA-384.
        assert_eq!(bundle["records"][0]["key_id"], json!(hex::encode(&kid)));
        let refusal = "its producer envelope does not verify";
        refused(build_evidence_bundle(&source(), &build), refusal);
        let wrong = std::slice::from_ref(&other);
        refused(
            build_evidence_bundle_with_keys(&source(), &build, wrong),
            refusal,
        );

        let carried = [bundle["records"][0].clone()];
        let unproven = UnprovenOptions::new(cid(&record));
        let loose = build_unproven_bundle_with_keys(&carried, &unproven, keys).unwrap();
        // With no matching candidate the record is carried unchecked: strict
        // verification never counts it as a pass.
        for built in [
            build_unproven_bundle(&carried, &unproven).unwrap(),
            build_unproven_bundle_with_keys(&carried, &unproven, wrong).unwrap(),
        ] {
            let result = verify_bundle_strict(&built, &StrictOptions::default());
            assert_eq!(result.records[0].signature, UNCHECKED);
            assert_eq!(result.verdict(), "INCOMPLETE");
        }
        for built in [&bundle, &loose] {
            let result = verify_bundle_strict_with_keys(built, &StrictOptions::default(), keys);
            assert_eq!(result.records[0].signature, AUTHORED, "alg {alg}");
        }
    }
}

/// A producer whose records are signed with ML-DSA declares the Ed25519 key it
/// countersigns with, the only kind a `countersign/v1` signer can be
/// (agent-action-capsule#1062): the builder writes it unchanged next to the
/// records' ML-DSA thumbprints, and the Bundle verifies under the ML-DSA keys.
#[test]
fn an_mldsa_producer_declares_its_ed25519_countersigning_key() {
    let node = SigningKey::from_bytes(&[0x5A; 32])
        .verifying_key()
        .to_bytes();
    for (alg, hash) in [
        (cosekey::ALG_MLDSA65, ThumbprintHash::Sha256),
        (cosekey::ALG_MLDSA87, ThumbprintHash::Sha384),
    ] {
        let record = capsule("mldsa-producer", CapsuleSpec::default());
        let (envelope, key, kid) = mldsa_envelope(alg, 3, hash, &cid(&record));
        let mut records = Records::default();
        records.held.insert(
            cid(&record),
            StoredRecord {
                capsule: jcs(&record).unwrap(),
                producer_envelope: envelope,
            },
        );
        let source = make_log(&[cid(&record)], records, None);
        let mut build = options(&record, Interval::From(1));
        build.producer_key = Some(node);
        let keys = std::slice::from_ref(&key);
        let bundle = build_evidence_bundle_with_keys(&source, &build, keys).unwrap();
        assert_eq!(
            bundle["extensions"]["producer-key/v1"],
            json!({"public_key": hex::encode(node)})
        );
        assert_eq!(bundle["records"][0]["key_id"], json!(hex::encode(&kid)));
        let result = verify_bundle_strict_with_keys(&bundle, &StrictOptions::default(), keys);
        assert_eq!(result.records[0].signature, AUTHORED, "alg {alg}");
        assert_eq!(result.verdict(), "VALID", "alg {alg}");
    }
}

/// A record signed with ML-DSA, naming its key in the `hash` form.
fn mldsa_record(action_id: &str, alg: i64, seed: u8, hash: ThumbprintHash) -> (Value, Key) {
    let mut record = capsule(action_id, CapsuleSpec::default());
    let (envelope, key, kid) = mldsa_envelope(alg, seed, hash, &cid(&record));
    record["signature"] = json!(hex::encode(envelope));
    record["key_id"] = json!(hex::encode(kid));
    (record, key)
}

/// An outer Bundle carrying a `composed/v1` block that joins the two records
/// on `same_key`, and that block.
fn same_key_container(a: &Value, b: &Value) -> (Value, Value) {
    let member = |id: &str, record: &Value| {
        let body = json!({"root": cid(record), "records": [record]});
        let digest = agent_action_capsule::bundle::bundle_digest(&body).unwrap();
        json!({"id": id, "observer": id, "request_digest": cid(record),
               "outcome": "artifact", "digest": digest, "bundle": body})
    };
    let observer = |id: &str| json!({"id": id, "role": "party", "custody_domain": id});
    let mut block = json!({
        "observers": [observer("a"), observer("b")],
        "members": [member("a", a), member("b", b)],
        "joins": [{"members": ["a", "b"], "basis": "same_key", "state": "agree"}],
        // Replaced below: the digest does not cover itself.
        "composed_digest": ABSENT,
    });
    block["composed_digest"] = json!(composed_digest(&block).unwrap());
    let container = json!({
        "bundle_version": "2", "bundle_kind": "evidence-bundle/v2",
        "root": cid(a), "records": [a], "extensions": {COMPOSED_KIND: block},
    });
    (container, block)
}

#[test]
fn a_same_key_join_reads_mldsa_signers() {
    let long = |action, seed, hash| mldsa_record(action, cosekey::ALG_MLDSA87, seed, hash);
    let (a, key) = long("a", 1, ThumbprintHash::Sha256);
    let (same, _) = long("b", 1, ThumbprintHash::Sha384);
    let (different, other) = long("b", 2, ThumbprintHash::Sha256);
    let (short_a, short) = mldsa_record("a", cosekey::ALG_MLDSA65, 3, ThumbprintHash::Sha256);
    let (short_b, _) = mldsa_record("b", cosekey::ALG_MLDSA65, 3, ThumbprintHash::Sha256);
    // Name, the two records, the keys, the derived state and the key source.
    type Case<'a> = (
        &'a str,
        &'a Value,
        &'a Value,
        Vec<Key>,
        Option<&'a str>,
        &'a str,
    );
    let cases: [Case; 5] = [
        (
            "-49",
            &short_a,
            &short_b,
            vec![short],
            Some("agree"),
            "record_signature",
        ),
        (
            "SHA-256 and SHA-384",
            &a,
            &same,
            vec![key.clone()],
            Some("agree"),
            "record_signature",
        ),
        (
            "two verified keys",
            &a,
            &different,
            vec![key, other.clone()],
            Some("unjoined"),
            "record_signature",
        ),
        ("no key", &a, &same, vec![], None, "none"),
        ("wrong key", &a, &same, vec![other], None, "none"),
    ];
    for (name, a, b, keys, derived, source) in cases {
        let (container, block) = same_key_container(a, b);
        let opts = BundleOptions::default();
        let nested = |result: Vec<agent_action_capsule::bundle::ExtensionResult>| {
            result[0].composed.clone().unwrap()
        };
        let strict = verify_bundle_strict_with_keys(&container, &StrictOptions::default(), &keys);
        let signature = if source == "none" {
            UNCHECKED
        } else {
            AUTHORED
        };
        assert_eq!(strict.records[0].signature, signature, "{name}");
        let paths: [(&str, ComposedResult); 3] = [
            ("direct", verify_composed_with_keys(&block, &opts, &keys)),
            (
                "plain",
                nested(verify_bundle_with_keys(&container, &opts, &keys).extensions),
            ),
            ("strict", nested(strict.base.extensions)),
        ];
        for (path, composed) in paths {
            let join = &composed.joins[0];
            assert_eq!(join.derived.as_deref(), derived, "{name} {path}");
            assert!(
                join.key_sources.iter().all(|s| s.source == source),
                "{name} {path}"
            );
            if derived == Some("unjoined") {
                assert_eq!(json!(join.keys[0].key), a["key_id"], "{name} {path}");
            }
        }
        // Without candidate keys no ML-DSA root record has a key.
        let plain = verify_composed(&block, &opts);
        assert_eq!(plain.joins[0].derived, None, "{name}");
    }
}

/// On a join that is not keyed, one public key under two producer signatures
/// makes an agreement redundant, however each `key_id` names it (bundle -04,
/// `composed/v1` Observers).
#[test]
fn one_signer_makes_an_agreement_redundant() {
    let long = |action, seed, hash| mldsa_record(action, cosekey::ALG_MLDSA87, seed, hash);
    let (a, key) = long("a", 1, ThumbprintHash::Sha256);
    let (same, _) = long("b", 1, ThumbprintHash::Sha384);
    let (different, other) = long("b", 2, ThumbprintHash::Sha384);
    // Signed over another record's Capsule ID, so it does not verify.
    let mut forged = same.clone();
    forged["signature"] = long("c", 1, ThumbprintHash::Sha384).0["signature"].clone();
    let ed25519 = |action: &str, upper: bool| {
        let mut record = capsule(action, CapsuleSpec::default());
        record["signature"] = json!(hex::encode(envelope(&cid(&record))));
        let key_id = producer_key_hex();
        record["key_id"] = json!(if upper { key_id.to_uppercase() } else { key_id });
        record
    };
    let (lower_a, lower_b, upper_b) =
        (ed25519("a", false), ed25519("b", false), ed25519("b", true));
    let keys = [key, other];
    // Name, the two records, whether to compare `/action_id`, the derived
    // state, the corroboration result and its reasons.
    type Case<'a> = (
        &'a str,
        &'a Value,
        &'a Value,
        bool,
        &'a str,
        &'a str,
        &'a [&'a str],
    );
    let cases: [Case; 6] = [
        (
            "SHA-256 and SHA-384",
            &a,
            &same,
            false,
            "agree",
            "redundant",
            &["same_key"],
        ),
        (
            "Ed25519 hex cases",
            &lower_a,
            &upper_b,
            false,
            "agree",
            "redundant",
            &["same_key"],
        ),
        (
            "equal key_id",
            &lower_a,
            &lower_b,
            false,
            "agree",
            "redundant",
            &["same_key_id"],
        ),
        (
            "two keys",
            &a,
            &different,
            false,
            "agree",
            "corroborating",
            &[],
        ),
        (
            "signature does not verify",
            &a,
            &forged,
            false,
            "agree",
            "corroborating",
            &[],
        ),
        (
            "mismatch",
            &a,
            &same,
            true,
            "mismatch",
            "not_applicable",
            &[],
        ),
    ];
    for (name, a, b, compare, derived, result, reasons) in cases {
        let (_, mut block) = same_key_container(a, b);
        let operator = a["operator"].as_str().unwrap();
        let mut join = json!({
            "members": ["a", "b"], "basis": "pre_agreed_identifier", "state": derived,
            "pointer": "/operator",
            "identifier_digest": hex::encode(<Sha256 as Digest>::digest(operator.as_bytes())),
        });
        if compare {
            join["compare"] = json!(["/action_id"]);
        }
        block["joins"] = json!([join]);
        block["composed_digest"] = json!(composed_digest(&block).unwrap());

        let composed = verify_composed_with_keys(&block, &BundleOptions::default(), &keys);
        assert_eq!(
            composed.joins[0].derived.as_deref(),
            Some(derived),
            "{name}"
        );
        assert_eq!(composed.corroboration[0].result, result, "{name}");
        assert_eq!(composed.corroboration[0].reasons, reasons, "{name}");
    }
}

#[test]
fn candidate_keys_leave_an_ed25519_bundle_unchanged() {
    let (source, caps) = chain();
    let bundle = build_evidence_bundle(&source, &options(&caps[2], Interval::From(1))).unwrap();
    // Every field named: the options struct callers build stays as it was.
    let strict = StrictOptions {
        require_signature: true,
        witness_directory: None,
        category: Default::default(),
    };
    let (_, key) = mldsa_bundle(cosekey::ALG_MLDSA65, 4, ThumbprintHash::Sha256);
    let without = verify_bundle_strict(&bundle, &strict);
    let with = verify_bundle_strict_with_keys(&bundle, &strict, &[key]);
    assert_eq!(with.records, without.records);
    assert!(with.records.iter().all(|r| r.signature == AUTHORED));
    assert_eq!(with.claims, without.claims);
    assert_eq!((with.verdict(), without.verdict()), ("VALID", "VALID"));
}

// -- success ------------------------------------------------------------------

#[test]
fn whole_log_range_is_valid() {
    let (source, caps) = chain();
    let bundle = build_evidence_bundle(&source, &options(&caps[2], Interval::From(1))).unwrap();
    let ids: Vec<String> = caps.iter().map(cid).collect();
    assert_eq!(record_ids(&bundle), ids);
    let cert = &bundle["completeness_certificate"];
    assert_eq!(
        (cert["first_seq"].clone(), cert["last_seq"].clone()),
        (json!(1), json!(3))
    );
    assert_eq!(cert["body_digests"], json!(ids));
    assert!(bundle["completeness"].get("selection").is_none());
    for record in bundle["records"].as_array().unwrap() {
        assert_eq!(record["key_id"], json!(producer_key_hex()));
    }
    assert_eq!(verdict(&bundle), "VALID");
}

#[test]
fn suffix_range_is_valid() {
    let (source, caps) = chain();
    let mut opts = options(&caps[2], Interval::From(2));
    opts.closure_depth = 1;
    let bundle = build_evidence_bundle(&source, &opts).unwrap();
    assert_eq!(record_ids(&bundle), [cid(&caps[1]), cid(&caps[2])]);
    assert_eq!(verdict(&bundle), "VALID");
}

#[test]
fn no_range_is_producer_selected_and_incomplete() {
    let (source, caps) = chain();
    let mut opts = options(&caps[1], Interval::ProducerSelected);
    opts.closure_depth = 0;
    let bundle = build_evidence_bundle(&source, &opts).unwrap();
    assert_eq!(record_ids(&bundle), [cid(&caps[1])]);
    assert_eq!(
        bundle["completeness"]["selection"],
        json!("producer-selected")
    );
    assert!(bundle["completeness_certificate"]
        .get("range_proof")
        .is_none());
    assert_eq!(claims(&bundle)["per_record_membership"], "pass");
    assert_eq!(verdict(&bundle), "INCOMPLETE");
}

#[test]
fn checkpoint_fields_come_from_the_signed_statement() {
    let (source, caps) = chain();
    let bundle = build_evidence_bundle(&source, &options(&caps[0], Interval::From(1))).unwrap();
    let cp = &bundle["checkpoint"];
    let cose = B64.decode(cp["cose"].as_str().unwrap()).unwrap();
    let decoded = verify_checkpoint_cose_offline(&cose).decoded.unwrap();
    assert_eq!(cp["log_id"], json!(decoded.log_id));
    assert_eq!(cp["mmr_size"], json!(decoded.mmr_size));
    assert_eq!(cp["root"], json!(decoded.root));
    assert_eq!(cp["prev_size"], json!(decoded.prev_size));
    assert_eq!(cp["prev_root"], json!(decoded.prev_root));
    assert_eq!(cp["key_id"], json!(decoded.key_id));
    assert_eq!(cp["timestamp"], json!(decoded.timestamp));
}

#[test]
fn include_carries_further_records() {
    let (source, caps) = chain();
    let mut opts = options(&caps[2], Interval::ProducerSelected);
    opts.closure_depth = 0;
    opts.include = vec![cid(&caps[0])];
    let bundle = build_evidence_bundle(&source, &opts).unwrap();
    assert_eq!(record_ids(&bundle), [cid(&caps[0]), cid(&caps[2])]);
}

#[test]
fn an_unsigned_record_is_carried_unsigned_and_incomplete() {
    let mut records = Records::default();
    let a = capsule("unsigned", CapsuleSpec::default());
    records.put(&a, false);
    let source = make_log(&[cid(&a)], records, None);
    let bundle = build_evidence_bundle(&source, &options(&a, Interval::From(1))).unwrap();
    let record = &bundle["records"][0];
    assert!(record.get("signature").is_none() && record.get("key_id").is_none());
    assert_eq!(claims(&bundle)["signatures"], "withheld");
    assert_eq!(verdict(&bundle), "INCOMPLETE");
}

#[test]
fn a_missing_citation_is_declared_and_incomplete() {
    let mut records = Records::default();
    let a = capsule(
        "cites-absent",
        CapsuleSpec {
            cites: &[ABSENT],
            ..Default::default()
        },
    );
    records.put(&a, true);
    let source = make_log(&[cid(&a)], records, None);
    let bundle = build_evidence_bundle(&source, &options(&a, Interval::From(1))).unwrap();
    assert_eq!(bundle["completeness"]["missing"], json!([ABSENT]));
    assert_eq!(
        bundle["completeness"]["records_mode"],
        json!("declared_incomplete")
    );
    assert_eq!(verdict(&bundle), "INCOMPLETE");
}

fn overlay(entries: &[(&str, Value)]) -> BTreeMap<String, Map<String, Value>> {
    entries
        .iter()
        .map(|(id, members)| (id.to_string(), members.as_object().unwrap().clone()))
        .collect()
}

#[test]
fn disclosures_and_payloads_mode() {
    let (source, caps) = chain();
    let root = cid(&caps[0]);
    let mut opts = options(&caps[0], Interval::ProducerSelected);
    opts.closure_depth = 0;

    let mut revealed_opts = opts.clone();
    revealed_opts.disclosures = overlay(&[(&root, json!({"agent_input": {"step": 0}}))]);
    let revealed = build_evidence_bundle(&source, &revealed_opts).unwrap();
    assert_eq!(revealed["completeness"]["payloads_mode"], json!("all"));
    assert_eq!(claims(&revealed)["disclosures"], "pass");

    let plain = build_evidence_bundle(&source, &opts).unwrap();
    assert_eq!(plain["completeness"]["payloads_mode"], json!("selected"));

    let mut declared_opts = opts.clone();
    declared_opts.payloads_mode = Some(PayloadsMode::All);
    let declared = build_evidence_bundle(&source, &declared_opts).unwrap();
    assert_eq!(
        declared["completeness"]["payloads_mode"],
        json!("all"),
        "material carried elsewhere is the caller's claim"
    );

    let mut gap = options(&caps[2], Interval::From(1));
    gap.payloads_mode = Some(PayloadsMode::All);
    gap.disclosures = overlay(&[(&cid(&caps[1]), json!({})), (&root, json!({}))]);
    refused(build_evidence_bundle(&source, &gap), "does not reveal");
}

#[test]
fn extensions_verification_and_producer_key() {
    let (source, caps) = chain();
    let key: [u8; 32] = std::array::from_fn(|i| i as u8);
    let mut opts = options(&caps[0], Interval::From(1));
    opts.producer_key = Some(key);
    opts.extensions = json!({"example/notes": {"n": 1}})
        .as_object()
        .unwrap()
        .clone();
    opts.verification = Some(
        json!({"producer": "tests", "checks": []})
            .as_object()
            .unwrap()
            .clone(),
    );
    let bundle = build_evidence_bundle(&source, &opts).unwrap();
    assert_eq!(
        bundle["extensions"],
        json!({"example/notes": {"n": 1}, "producer-key/v1": {"public_key": hex::encode(key)}})
    );
    assert_eq!(
        bundle["verification"],
        json!({"producer": "tests", "checks": []})
    );
    assert_eq!(verdict(&bundle), "VALID");
    for owned in ["producer-key/v1", "composed/v1", "record-keys/v1"] {
        let mut bad = options(&caps[0], Interval::From(1));
        bad.extensions.insert(owned.into(), json!({}));
        refused(build_evidence_bundle(&source, &bad), "owns");
    }
}

#[test]
fn proof_source_from_cll_reads_the_backend() {
    let (source, caps) = chain();
    let ids: Vec<String> = caps.iter().map(cid).collect();
    let leaves: Vec<String> = source.leaves().unwrap().iter().map(hex::encode).collect();
    assert_eq!(leaves, ids);
    let cose = source.checkpoint().unwrap();
    assert!(verify_checkpoint_cose_offline(&cose).ok);
    let proof: InclusionProof = source.inclusion_proof(2).unwrap();
    assert_eq!((proof.kind.as_str(), proof.leaf_index), ("inclusion", 1));
    let range: RangeProof = source.range_proof(2).unwrap();
    assert_eq!(
        (
            range.from_seq,
            range.to_seq,
            range.from_index,
            range.to_index
        ),
        (2, 3, 1, 2)
    );
    assert!(source.range_proof(0).is_err() && source.range_proof(4).is_err());
    assert!(source.inclusion_proof(0).is_err() && source.inclusion_proof(4).is_err());
    assert!(source.record(&ids[0]).unwrap().is_some());
    assert!(source.record(ABSENT).unwrap().is_none());
}

// -- tamper -------------------------------------------------------------------

fn flip(text: &str) -> String {
    let first = if text.starts_with('0') { "1" } else { "0" };
    format!("{first}{}", &text[1..])
}

fn flip_at(value: &mut Value) {
    *value = json!(flip(value.as_str().unwrap()));
}

#[test]
fn a_one_byte_change_is_invalid() {
    let (source, caps) = chain();
    let mut opts = options(&caps[2], Interval::From(2));
    opts.closure_depth = 1;
    let bundle = build_evidence_bundle(&source, &opts).unwrap();
    assert_eq!(verdict(&bundle), "VALID");
    let member = cid(&caps[1]);
    for place in [
        "record",
        "body_digest",
        "inclusion_proof",
        "range_witness",
        "cose",
        "checkpoint_root",
    ] {
        let mut bad = bundle.clone();
        match place {
            "record" => flip_at(&mut bad["records"][0]["action_id"]),
            "body_digest" => flip_at(&mut bad["completeness_certificate"]["body_digests"][0]),
            "inclusion_proof" => {
                let proof =
                    &mut bad["completeness_certificate"]["memberships"][&member]["inclusion_proof"];
                let key = ["witness", "peaks_left", "peaks_right"]
                    .into_iter()
                    .find(|k| !proof[*k].as_array().unwrap().is_empty())
                    .unwrap();
                flip_at(&mut proof[key][0]);
            }
            "range_witness" => {
                flip_at(&mut bad["completeness_certificate"]["range_proof"]["witness"][0])
            }
            "cose" => {
                let mut raw = B64
                    .decode(bad["checkpoint"]["cose"].as_str().unwrap())
                    .unwrap();
                *raw.last_mut().unwrap() ^= 1;
                bad["checkpoint"]["cose"] = json!(B64.encode(raw));
            }
            _ => flip_at(&mut bad["checkpoint"]["root"]),
        }
        assert_eq!(verdict(&bad), "INVALID", "{place}");
    }
}

// -- refusals -----------------------------------------------------------------

#[test]
fn interval_from_must_be_a_seq_in_the_log() {
    // Required by type: `BuildOptions::new` takes it, and there is no Default.
    let (source, caps) = chain();
    refused(
        build_evidence_bundle(&source, &options(&caps[0], Interval::From(0))),
        "interval_from must be a seq of at least 1",
    );
    refused(
        build_evidence_bundle(&source, &options(&caps[0], Interval::From(9))),
        "past the checkpoint tip",
    );
}

#[test]
fn a_record_below_interval_from_is_refused_by_name() {
    let (source, caps) = chain();
    let mut opts = options(&caps[2], Interval::From(2));
    opts.closure_depth = 2;
    refused(
        build_evidence_bundle(&source, &opts),
        &format!("below interval_from 2: {} (seq 1)", cid(&caps[0])),
    );
    let mut opts = options(&caps[2], Interval::From(3));
    opts.closure_depth = 0;
    opts.include = vec![cid(&caps[0])];
    refused(build_evidence_bundle(&source, &opts), "below interval_from");
}

#[test]
fn a_range_over_a_non_record_leaf_is_refused() {
    let mut records = Records::default();
    let (a, b) = (
        capsule("a", CapsuleSpec::default()),
        capsule("b", CapsuleSpec::default()),
    );
    records.put(&a, true);
    records.put(&b, true);
    let stamp = "cd".repeat(32); // a leaf the store does not hold as a record
    let source = make_log(&[cid(&a), stamp, cid(&b)], records, None);
    refused(
        build_evidence_bundle(&source, &options(&b, Interval::From(1))),
        "seq 2 in the interval is not a record",
    );
    let bundle = build_evidence_bundle(&source, &options(&b, Interval::From(3))).unwrap();
    assert_eq!(verdict(&bundle), "VALID");
}

#[test]
fn an_uncovered_record_is_refused() {
    let mut records = Records::default();
    let (a, late) = (
        capsule("a", CapsuleSpec::default()),
        capsule("late", CapsuleSpec::default()),
    );
    records.put(&a, true);
    records.put(&late, true);
    let source = make_log(&[cid(&a), cid(&late)], records, Some(1));
    refused(
        build_evidence_bundle(&source, &options(&late, Interval::ProducerSelected)),
        "is not a leaf at or below the checkpoint (not yet covered, or not in this log)",
    );
}

#[test]
fn unknown_root_and_include_are_refused() {
    let (source, caps) = chain();
    refused(
        build_evidence_bundle(
            &source,
            &BuildOptions::new(ABSENT, Interval::ProducerSelected),
        ),
        "no such record",
    );
    let mut opts = options(&caps[0], Interval::ProducerSelected);
    opts.include = vec![ABSENT.to_string()];
    refused(
        build_evidence_bundle(&source, &opts),
        "include: no such record",
    );
}

#[test]
fn bad_options_are_refused() {
    let (source, caps) = chain();
    let root = cid(&caps[0]);
    let base = {
        let mut o = options(&caps[0], Interval::ProducerSelected);
        o.closure_depth = 0;
        o
    };
    let cases: Vec<(BuildOptions, &str)> = vec![
        (
            BuildOptions {
                disclosures: overlay(&[(ABSENT, json!({"agent_input": {}}))]),
                ..base.clone()
            },
            "does not carry",
        ),
        (
            BuildOptions {
                disclosures: overlay(&[(&root, json!({"tool_args": {}}))]),
                ..base.clone()
            },
            "not disclosure-eligible",
        ),
        (
            BuildOptions {
                disclosures: overlay(&[(&root, json!({"agent_input": {"step": 0}}))]),
                suppressed_fields: vec!["agent_input".into()],
                ..base.clone()
            },
            "declared suppressed",
        ),
        (
            BuildOptions {
                suppressed_fields: vec!["tool_args".into()],
                ..base.clone()
            },
            "suppressed_fields names",
        ),
    ];
    for (opts, message) in cases {
        refused(build_evidence_bundle(&source, &opts), message);
    }
}

#[test]
fn a_mismatched_disclosure_is_refused_by_the_self_check() {
    let (source, caps) = chain();
    let mut opts = options(&caps[0], Interval::ProducerSelected);
    opts.closure_depth = 0;
    opts.disclosures = overlay(&[(&cid(&caps[0]), json!({"agent_input": {"step": 9}}))]);
    refused(build_evidence_bundle(&source, &opts), "does not verify");
}

/// A ProofSource that wraps a good one and lies in one member.
struct Lying<'a> {
    base: &'a CllProofSource<Records>,
    lie: Lie,
}

#[derive(Clone)]
enum Lie {
    EmptyCheckpoint,
    DropLastLeaf,
    ExtraLeaf,
    OtherCapsule(Vec<u8>),
    WrongEnvelope,
    NotJson,
    WrongInclusion,
    WrongRange,
    SwapLeaves,
    CorruptInclusionWitness,
    EditedRecord(String),
    MalformedInclusion,
    MalformedRange,
    FlippedCheckpointSignature,
}

impl ProofSource for Lying<'_> {
    fn checkpoint(&self) -> Result<Vec<u8>, BuildError> {
        match self.lie {
            Lie::EmptyCheckpoint => Ok(Vec::new()),
            Lie::FlippedCheckpointSignature => {
                // The signature is the COSE_Sign1's last element: its last byte.
                let mut cose = self.base.checkpoint()?;
                *cose.last_mut().unwrap() ^= 1;
                Ok(cose)
            }
            _ => self.base.checkpoint(),
        }
    }

    fn leaves(&self) -> Result<Vec<[u8; 32]>, BuildError> {
        let mut leaves = self.base.leaves()?;
        match self.lie {
            Lie::DropLastLeaf => {
                leaves.pop();
            }
            Lie::ExtraLeaf => leaves.push([0xcd; 32]),
            Lie::SwapLeaves => leaves.swap(0, 1),
            _ => {}
        }
        Ok(leaves)
    }

    fn record(&self, capsule_id: &str) -> Result<Option<StoredRecord>, BuildError> {
        let held = self.base.record(capsule_id)?;
        Ok(match &self.lie {
            Lie::OtherCapsule(bytes) => Some(StoredRecord {
                capsule: bytes.clone(),
                producer_envelope: Vec::new(),
            }),
            Lie::WrongEnvelope => held.map(|r| StoredRecord {
                producer_envelope: envelope(ABSENT),
                ..r
            }),
            Lie::NotJson => Some(StoredRecord {
                capsule: b"not json".to_vec(),
                producer_envelope: Vec::new(),
            }),
            Lie::EditedRecord(id) if id == capsule_id => held.map(|r| {
                // New content under the same capsule_id member.
                let mut edited: Value = serde_json::from_slice(&r.capsule).unwrap();
                edited["action_id"] = json!("edited");
                StoredRecord {
                    capsule: jcs(&edited).unwrap(),
                    ..r
                }
            }),
            _ => held,
        })
    }

    fn inclusion_proof(&self, seq: u64) -> Result<InclusionProof, BuildError> {
        let mut proof = self.base.inclusion_proof(seq)?;
        match self.lie {
            Lie::WrongInclusion => proof.leaf_index = (proof.leaf_index + 1) % 3,
            Lie::CorruptInclusionWitness => {
                let list = [
                    &mut proof.witness,
                    &mut proof.peaks_left,
                    &mut proof.peaks_right,
                ]
                .into_iter()
                .find(|l| !l.is_empty())
                .unwrap();
                list[0] = flip(&list[0]);
            }
            Lie::MalformedInclusion => proof.kind = "bogus".into(),
            _ => {}
        }
        Ok(proof)
    }

    fn range_proof(&self, first_seq: u64) -> Result<RangeProof, BuildError> {
        let mut proof = self.base.range_proof(first_seq)?;
        match self.lie {
            Lie::WrongRange => proof.witness[0] = flip(&proof.witness[0]),
            Lie::MalformedRange => proof.witness[0] = "zz".into(),
            _ => {}
        }
        Ok(proof)
    }
}

#[test]
fn a_source_that_lies_is_refused() {
    let (source, caps) = chain();
    let other = jcs(&capsule("other", CapsuleSpec::default())).unwrap();
    let cases = [
        (Lie::EmptyCheckpoint, "the checkpoint does not verify"),
        (
            Lie::FlippedCheckpointSignature,
            "the checkpoint does not verify",
        ),
        (Lie::DropLastLeaf, "the source gave 2 leaves"),
        (Lie::ExtraLeaf, "the source gave 4 leaves"),
        (Lie::OtherCapsule(other), "different capsule"),
        (Lie::WrongEnvelope, "envelope does not verify"),
        (Lie::NotJson, "not a JSON object"),
        (Lie::WrongInclusion, "does not verify"),
    ];
    for (lie, message) in cases {
        let lying = Lying { base: &source, lie };
        refused(
            build_evidence_bundle(&lying, &options(&caps[2], Interval::ProducerSelected)),
            message,
        );
    }
    // With a range, from the start and as a suffix: the strict verifier
    // catches each lie.
    let root = cid(&caps[2]);
    let ranged = [
        (Lie::WrongRange, "interval_coverage"),
        (Lie::SwapLeaves, "the bundle does not verify"),
        (Lie::CorruptInclusionWitness, "membership_proof_invalid"),
        (
            Lie::EditedRecord(root.clone()),
            &format!("record_identity_invalid:{root}") as &str,
        ),
    ];
    for (lie, message) in ranged {
        for first in [1, 2] {
            if matches!(lie, Lie::SwapLeaves) && first == 2 {
                continue; // the swapped seqs 1 and 2 put a carried record below 2
            }
            if matches!(lie, Lie::WrongRange) && first == 1 {
                continue; // a whole-log range proof has no witness to corrupt
            }
            let lying = Lying {
                base: &source,
                lie: lie.clone(),
            };
            let mut opts = options(&caps[2], Interval::From(first));
            opts.closure_depth = 3 - first;
            refused(build_evidence_bundle(&lying, &opts), message);
        }
    }
    refused(
        build_evidence_bundle(
            &Lying {
                base: &source,
                lie: Lie::EditedRecord(root.clone()),
            },
            &options(&caps[2], Interval::ProducerSelected),
        ),
        &format!("record_identity_invalid:{root}"),
    );
}

#[test]
fn a_malformed_source_proof_is_refused_before_assembly() {
    let (source, caps) = chain();
    let mut alone = options(&caps[2], Interval::ProducerSelected);
    alone.closure_depth = 0;
    refused(
        build_evidence_bundle(
            &Lying {
                base: &source,
                lie: Lie::MalformedInclusion,
            },
            &alone,
        ),
        "the source's inclusion proof for seq 3 is malformed",
    );
    let mut opts = options(&caps[2], Interval::From(2));
    opts.closure_depth = 1;
    refused(
        build_evidence_bundle(
            &Lying {
                base: &source,
                lie: Lie::MalformedRange,
            },
            &opts,
        ),
        "the source's range proof from seq 2 is malformed",
    );
}

#[test]
fn proofs_carry_only_their_wire_members() {
    let (source, caps) = chain();
    let bundle = build_evidence_bundle(&source, &options(&caps[2], Interval::From(1))).unwrap();
    let cert = &bundle["completeness_certificate"];
    let keys = |v: &Value| -> Vec<String> { v.as_object().unwrap().keys().cloned().collect() };
    let mut range = keys(&cert["range_proof"]);
    range.sort();
    assert_eq!(
        range,
        [
            "from_index",
            "from_seq",
            "size",
            "to_index",
            "to_seq",
            "witness"
        ]
    );
    for member in cert["memberships"].as_object().unwrap().values() {
        let mut inclusion = keys(&member["inclusion_proof"]);
        inclusion.sort();
        assert_eq!(
            inclusion,
            [
                "kind",
                "leaf_index",
                "peaks_left",
                "peaks_right",
                "size",
                "v",
                "witness"
            ]
        );
    }
}

#[test]
fn a_dyn_proof_source_builds() {
    let (source, caps) = chain();
    let dynamic: &dyn ProofSource = &source;
    let bundle = build_evidence_bundle(dynamic, &options(&caps[2], Interval::From(1))).unwrap();
    assert_eq!(verdict(&bundle), "VALID");
}

#[test]
fn a_store_error_other_than_not_found_propagates() {
    let (_, caps) = chain();
    let leaves: Vec<String> = caps.iter().map(cid).collect();
    let broken = Records {
        broken: true,
        ..Default::default()
    };
    let source = make_log(&leaves, broken, None);
    let err = refused(
        build_evidence_bundle(&source, &options(&caps[0], Interval::ProducerSelected)),
        "the record store failed",
    );
    assert!(err.source().unwrap().downcast_ref::<DiskError>().is_some());
}

#[test]
fn a_log_without_a_checkpoint_is_refused() {
    let source = proof_source_from_cll(&MemoryStore::new(), Records::default()).unwrap();
    refused(
        build_evidence_bundle(
            &source,
            &BuildOptions::new(ABSENT, Interval::ProducerSelected),
        ),
        "no checkpoint",
    );
}

// -- the unproven form --------------------------------------------------------

#[test]
fn unproven_bundle_carries_no_log_proof() {
    let (_, caps) = chain();
    let bundle = build_unproven_bundle(&caps, &UnprovenOptions::new(cid(&caps[2]))).unwrap();
    assert!(bundle.get("checkpoint").is_none());
    assert!(bundle.get("completeness_certificate").is_none());
    assert_eq!(bundle["completeness"]["records_mode"], json!("complete"));
    assert_eq!(verdict(&bundle), "INCOMPLETE");
    let partial = build_unproven_bundle(&caps[1..], &UnprovenOptions::new(cid(&caps[2]))).unwrap();
    assert_eq!(partial["completeness"]["missing"], json!([cid(&caps[0])]));
}

#[test]
fn unproven_bundle_refusals() {
    let (_, caps) = chain();
    refused(
        build_unproven_bundle(&caps, &UnprovenOptions::new(ABSENT)),
        "not among the records",
    );
    let doubled: Vec<Value> = caps.iter().chain(&caps[..1]).cloned().collect();
    refused(
        build_unproven_bundle(&doubled, &UnprovenOptions::new(cid(&caps[0]))),
        "duplicate",
    );
    refused(
        build_unproven_bundle(&[json!({})], &UnprovenOptions::new("x")),
        "capsule_id",
    );
    let mut opts = UnprovenOptions::new(cid(&caps[0]));
    opts.disclosures = overlay(&[(ABSENT, json!({}))]);
    refused(build_unproven_bundle(&caps, &opts), "does not carry");
}

// -- round-1 review: signatures, digest, depth, payloads_mode -----------------

#[test]
fn an_inline_signature_without_an_envelope_is_dropped() {
    let a = capsule("inline", CapsuleSpec::default());
    let id = cid(&a);
    let good_sig = hex::encode(envelope(&id));
    let inline: [&[(&str, Value)]; 3] = [
        &[
            ("signature", json!(good_sig)),
            ("key_id", json!(producer_key_hex())),
        ],
        &[("signature", json!("zz")), ("key_id", json!("zz"))],
        &[("signature", json!(good_sig))],
    ];
    for fields in inline {
        let mut stored = a.clone();
        for (k, v) in fields {
            stored[*k] = v.clone();
        }
        let mut records = Records::default();
        records.held.insert(
            id.clone(),
            StoredRecord {
                capsule: jcs(&stored).unwrap(),
                producer_envelope: Vec::new(),
            },
        );
        let source = make_log(std::slice::from_ref(&id), records, None);
        let bundle = build_evidence_bundle(&source, &options(&a, Interval::From(1))).unwrap();
        let record = &bundle["records"][0];
        assert!(record.get("signature").is_none() && record.get("key_id").is_none());
        assert_eq!(claims(&bundle)["signatures"], "withheld");
        assert_eq!(verdict(&bundle), "INCOMPLETE");
    }
}

#[test]
fn a_bundle_with_no_canonical_digest_is_refused() {
    let (source, caps) = chain();
    let mut opts = options(&caps[0], Interval::From(1));
    opts.extensions = json!({"example/float": {"x": 1.5}})
        .as_object()
        .unwrap()
        .clone();
    refused(build_evidence_bundle(&source, &opts), "no canonical digest");
    let mut opts = options(&caps[0], Interval::From(1));
    opts.verification = Some(json!({"n": 1u64 << 60}).as_object().unwrap().clone());
    refused(build_evidence_bundle(&source, &opts), "no canonical digest");
}

#[test]
fn closure_depth_is_a_safe_integer_and_the_walk_stops_early() {
    let mut records = Records::default();
    let a = capsule("alone", CapsuleSpec::default());
    records.put(&a, true);
    let source = make_log(&[cid(&a)], records, None);
    let mut opts = options(&a, Interval::From(1));
    opts.closure_depth = (1 << 53) - 1;
    let started = std::time::Instant::now();
    let bundle = build_evidence_bundle(&source, &opts).unwrap();
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    assert_eq!(
        bundle["completeness"]["closure_depth"],
        json!((1u64 << 53) - 1)
    );
    assert_eq!(verdict(&bundle), "VALID");
    opts.closure_depth = 1 << 53;
    refused(build_evidence_bundle(&source, &opts), "safe integer");
    let mut unproven = UnprovenOptions::new(cid(&a));
    unproven.closure_depth = (1 << 53) - 1;
    build_unproven_bundle(std::slice::from_ref(&a), &unproven).unwrap();
    unproven.closure_depth = 1 << 53;
    refused(
        build_unproven_bundle(std::slice::from_ref(&a), &unproven),
        "safe integer",
    );
}

#[test]
fn payloads_mode_is_all_when_nothing_is_unrevealed() {
    let (source, caps) = chain();
    // No carried record commits a member: vacuously all, with no overlay.
    let mut opts = options(&caps[1], Interval::ProducerSelected);
    opts.closure_depth = 0;
    let bundle = build_evidence_bundle(&source, &opts).unwrap();
    assert_eq!(bundle["completeness"]["payloads_mode"], json!("all"));
    // The only committed member is suppressed.
    let mut opts = options(&caps[0], Interval::ProducerSelected);
    opts.closure_depth = 0;
    opts.suppressed_fields = vec!["agent_input".into()];
    let bundle = build_evidence_bundle(&source, &opts).unwrap();
    assert_eq!(bundle["completeness"]["payloads_mode"], json!("all"));
    let unproven =
        build_unproven_bundle(&caps[1..2], &UnprovenOptions::new(cid(&caps[1]))).unwrap();
    assert_eq!(unproven["completeness"]["payloads_mode"], json!("all"));
}

fn nested(levels: usize) -> Value {
    let mut value = json!(0);
    for _ in 0..levels {
        value = Value::Array(vec![value]);
    }
    value
}

#[test]
fn deeply_nested_caller_input_is_refused() {
    let (source, caps) = chain();
    let deep = nested(200);
    let mut opts = options(&caps[0], Interval::From(1));
    opts.extensions.insert("example/deep".into(), deep.clone());
    refused(
        build_evidence_bundle(&source, &opts),
        "extensions[example/deep] nests",
    );
    let mut opts = options(&caps[0], Interval::From(1));
    let mut verification = Map::new();
    verification.insert("deep".into(), deep.clone());
    opts.verification = Some(verification);
    refused(build_evidence_bundle(&source, &opts), "verification nests");
    let mut opts = options(&caps[0], Interval::From(1));
    opts.disclosures = overlay(&[(&cid(&caps[0]), json!({"agent_input": deep.clone()}))]);
    refused(
        build_evidence_bundle(&source, &opts),
        "nests arrays and objects",
    );

    let mut record = caps[0].clone();
    record["deep"] = deep.clone();
    refused(
        build_unproven_bundle(&[record], &UnprovenOptions::new(cid(&caps[0]))),
        "a record nests",
    );
    let mut unproven = UnprovenOptions::new(cid(&caps[0]));
    unproven.disclosures = overlay(&[(&cid(&caps[0]), json!({"agent_input": deep}))]);
    refused(
        build_unproven_bundle(&caps, &unproven),
        "nests arrays and objects",
    );
}

// -- proof_source_from_cll error paths ----------------------------------------

/// A CLL backend over a fixed state and entry list that can fail on demand.
struct FakeBackend {
    state: Option<State>,
    entries: Vec<Entry>,
    fail_scan: bool,
}

impl EntrySource for FakeBackend {
    fn scan_entries(&self, after_seq: u64, limit: usize) -> cll::log::Result<Vec<Entry>> {
        if self.fail_scan {
            return Err(cll::log::Error::new(ErrorCode::Storage, "scan down"));
        }
        Ok(self
            .entries
            .iter()
            .filter(|e| e.seq > after_seq)
            .take(limit)
            .cloned()
            .collect())
    }
}

impl CheckpointStateStore for FakeBackend {
    fn load_cll(&self) -> cll::log::Result<State> {
        self.state
            .clone()
            .ok_or_else(|| cll::log::Error::new(ErrorCode::Storage, "state down"))
    }

    fn commit_cll(&self, _: u64, _: Option<&[u8]>, _: &State) -> cll::log::Result<()> {
        Err(cll::log::Error::new(ErrorCode::Unsupported, "read-only"))
    }
}

fn fake_from_chain() -> (FakeBackend, Vec<Value>) {
    let (_, caps) = chain();
    let leaves: Vec<String> = caps.iter().map(cid).collect();
    let real = make_backend(&leaves, None);
    let backend = FakeBackend {
        state: Some(real.load_cll().unwrap()),
        entries: real.scan_entries(0, 100).unwrap(),
        fail_scan: false,
    };
    (backend, caps)
}

fn signed_records(caps: &[Value]) -> Records {
    let mut records = Records::default();
    for r in caps {
        records.put(r, true);
    }
    records
}

#[test]
fn proof_source_from_cll_error_paths() {
    let (good, caps) = fake_from_chain();
    // The fake itself works.
    let source = proof_source_from_cll(&good, signed_records(&caps)).unwrap();
    let bundle = build_evidence_bundle(&source, &options(&caps[2], Interval::From(1))).unwrap();
    assert_eq!(verdict(&bundle), "VALID");

    let state_down = FakeBackend {
        state: None,
        ..fake_from_chain().0
    };
    let err = proof_source_from_cll(&state_down, Records::default())
        .err()
        .unwrap();
    assert!(err.to_string().contains("checkpoint state"));
    let cause = err
        .source()
        .unwrap()
        .downcast_ref::<cll::log::Error>()
        .unwrap();
    assert_eq!(cause.code(), ErrorCode::Storage);

    let scan_down = FakeBackend {
        fail_scan: true,
        ..fake_from_chain().0
    };
    let err = proof_source_from_cll(&scan_down, Records::default())
        .err()
        .unwrap();
    assert!(err.to_string().contains("entries"));
    assert!(err
        .source()
        .unwrap()
        .downcast_ref::<cll::log::Error>()
        .is_some());

    let (mut short_node, _) = fake_from_chain();
    short_node.state.as_mut().unwrap().nodes[0] = vec![0; 31];
    let err = proof_source_from_cll(&short_node, Records::default())
        .err()
        .unwrap();
    assert!(err.to_string().contains("not 32 bytes"));

    let (mut short_entry, _) = fake_from_chain();
    short_entry.entries[0].value = vec![0; 31];
    let source = proof_source_from_cll(&short_entry, signed_records(&caps)).unwrap();
    refused(
        build_evidence_bundle(&source, &options(&caps[2], Interval::From(1))),
        "entry at seq 1 is not 32 bytes",
    );

    // A scan that ends early leaves too few leaves for the checkpoint.
    let (mut short_scan, _) = fake_from_chain();
    short_scan.entries.pop();
    let source = proof_source_from_cll(&short_scan, signed_records(&caps)).unwrap();
    refused(
        build_evidence_bundle(&source, &options(&caps[2], Interval::From(1))),
        "the source gave 2 leaves",
    );
}

#[test]
fn a_capsule_id_at_two_leaves_is_refused() {
    let mut records = Records::default();
    let a = capsule("twice", CapsuleSpec::default());
    records.put(&a, true);
    let id = cid(&a);
    let leaves = [id.clone(), id.clone()];
    let backend = FakeBackend {
        state: Some(signed_state(&leaves)),
        entries: (1..=2)
            .map(|seq| Entry {
                seq,
                value: hex::decode(&id).unwrap(),
                appended_at: appended_at(),
            })
            .collect(),
        fail_scan: false,
    };
    let source = proof_source_from_cll(&backend, records).unwrap();
    assert_eq!(source.leaves().unwrap().len(), 2);
    refused(
        build_evidence_bundle(&source, &options(&a, Interval::From(1))),
        "membership_record_missing:2",
    );
}

// -- leaf_content (Evidence Bundle -02) ---------------------------------------

fn padding(label: &str) -> Value {
    let mut body = json!({
        "record_type": "padding",
        "epistemic_type": "producer_claim",
        "store_nonce": json_digest(&json!(label)).unwrap(),
    });
    body["capsule_id"] = json!(json_digest(&body).unwrap());
    body
}

/// A source with the optional `leaf_content` capability over another.
struct WithContent<'a> {
    source: &'a CllProofSource<Records>,
    contents: HashMap<u64, Value>,
}

impl ProofSource for WithContent<'_> {
    fn checkpoint(&self) -> Result<Vec<u8>, BuildError> {
        self.source.checkpoint()
    }
    fn leaves(&self) -> Result<Vec<[u8; 32]>, BuildError> {
        self.source.leaves()
    }
    fn record(&self, capsule_id: &str) -> Result<Option<StoredRecord>, BuildError> {
        self.source.record(capsule_id)
    }
    fn inclusion_proof(&self, seq: u64) -> Result<InclusionProof, BuildError> {
        self.source.inclusion_proof(seq)
    }
    fn range_proof(&self, first_seq: u64) -> Result<RangeProof, BuildError> {
        self.source.range_proof(first_seq)
    }
    fn leaf_content(&self, seq: u64) -> Result<Option<Value>, BuildError> {
        Ok(self.contents.get(&seq).cloned())
    }
}

/// Records at seq 1 and 3, padding at 2 and at the tip, 4.
fn padded() -> (CllProofSource<Records>, Value, Value, HashMap<u64, Value>) {
    let mut records = Records::default();
    let (a, b) = (
        capsule("a", CapsuleSpec::default()),
        capsule("b", CapsuleSpec::default()),
    );
    records.put(&a, true);
    records.put(&b, true);
    let pads = HashMap::from([(2, padding("2")), (4, padding("4"))]);
    let leaves = [cid(&a), cid(&pads[&2]), cid(&b), cid(&pads[&4])];
    (make_log(&leaves, records, None), a, b, pads)
}

fn carrying(root: &Value, interval: Interval) -> BuildOptions {
    let mut options = options(root, interval);
    options.carry_non_record_leaves = true;
    options
}

#[test]
fn a_source_with_leaf_content_carries_padding_when_asked() {
    let (log, a, b, pads) = padded();
    let mut stored = pads.clone();
    for pad in stored.values_mut() {
        pad["signature"] = json!("00"); // envelope dropped
        pad["key_id"] = json!("11");
    }
    let source = WithContent {
        source: &log,
        contents: stored,
    };
    let bundle = build_evidence_bundle(&source, &carrying(&b, Interval::From(1))).unwrap();
    assert_eq!(
        bundle["completeness_certificate"]["non_record_leaves"],
        json!([{"seq": 2, "content": pads[&2]}, {"seq": 4, "content": pads[&4]}])
    );
    assert_eq!(record_ids(&bundle), vec![cid(&a), cid(&b)]);
    assert_eq!(verdict(&bundle), "VALID");
}

#[test]
fn carrying_non_record_leaves_is_off_by_default() {
    let (log, _, b, pads) = padded();
    let source = WithContent {
        source: &log,
        contents: pads,
    };
    refused(
        build_evidence_bundle(&source, &options(&b, Interval::From(1))),
        "seq 2 in the interval is not a record",
    );
}

#[test]
fn an_old_source_is_unchanged() {
    let (log, _, b, pads) = padded();
    assert_eq!(log.leaf_content(2).unwrap(), None);
    refused(
        build_evidence_bundle(&log, &carrying(&b, Interval::From(1))),
        "seq 2 in the interval is not a record",
    );
    let mut old_options = options(&b, Interval::ProducerSelected);
    old_options.closure_depth = 0;
    let old = build_evidence_bundle(&log, &old_options).unwrap();
    let mut new_options = carrying(&b, Interval::ProducerSelected);
    new_options.closure_depth = 0;
    let source = WithContent {
        source: &log,
        contents: pads,
    };
    let new = build_evidence_bundle(&source, &new_options).unwrap();
    assert_eq!(new, old);
    assert!(new["completeness_certificate"]
        .get("non_record_leaves")
        .is_none());
}

#[test]
fn no_padding_in_the_interval_means_no_member() {
    let (log, _, b, pads) = padded();
    refused(
        build_evidence_bundle(&log, &options(&b, Interval::From(3))),
        "seq 4",
    );
    let source = WithContent {
        source: &log,
        contents: pads.clone(),
    };
    let bundle = build_evidence_bundle(&source, &carrying(&b, Interval::From(3))).unwrap();
    assert_eq!(
        bundle["completeness_certificate"]["non_record_leaves"],
        json!([{"seq": 4, "content": pads[&4]}])
    );
}

#[test]
fn leaf_content_that_is_not_that_padding_is_refused() {
    let (log, _, b, pads) = padded();
    let mut wrong_nonce = pads[&2].clone();
    wrong_nonce["store_nonce"] = json!("00".repeat(32));
    let mut no_id = pads[&2].clone();
    no_id.as_object_mut().unwrap().remove("capsule_id");
    for (content, message) in [
        (
            json!({"record_type": "checkpoint_stamp"}),
            "not a padding record",
        ),
        (json!("padding"), "not a padding record"),
        (wrong_nonce, "does not hash to the leaf"),
        (no_id, "does not hash to the leaf"),
        (
            serde_json::from_str(r#"{"record_type": "padding", "weight": 0.5}"#).unwrap(),
            "no canonical digest",
        ),
    ] {
        let mut contents = pads.clone();
        contents.insert(2, content);
        let source = WithContent {
            source: &log,
            contents,
        };
        refused(
            build_evidence_bundle(&source, &carrying(&b, Interval::From(1))),
            message,
        );
    }
}

#[test]
fn a_malformed_padding_shape_is_refused_by_the_self_check() {
    let mut bad = json!({
        "record_type": "padding",
        "epistemic_type": "producer_claim",
        "store_nonce": "AB".repeat(32),
    });
    bad["capsule_id"] = json!(json_digest(&bad).unwrap());
    let mut records = Records::default();
    let a = capsule("a", CapsuleSpec::default());
    records.put(&a, true);
    let log = make_log(&[cid(&a), cid(&bad)], records, None);
    let source = WithContent {
        source: &log,
        contents: HashMap::from([(2, bad)]),
    };
    refused(
        build_evidence_bundle(&source, &carrying(&a, Interval::From(1))),
        "non_record_leaf_malformed:2",
    );
}

#[test]
fn carrying_over_a_range_without_padding_adds_no_member() {
    let (log, caps) = chain();
    let source = WithContent {
        source: &log,
        contents: HashMap::new(),
    };
    let bundle = build_evidence_bundle(&source, &carrying(&caps[2], Interval::From(1))).unwrap();
    assert!(bundle["completeness_certificate"]
        .get("non_record_leaves")
        .is_none());
}
