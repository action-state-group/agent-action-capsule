//! `anchor_inclusion` for Checkpointed Local Log material: the requester's
//! check of the verification-material kinds of the interop profile
//! (`spec/interop-profile-v3.md` §6.2.1, steps 1 to 14, and §6.2.3 for
//! `record_payload/1`). Feature `cll`.
//!
//! The material proves that an artifact's digest is an entry committed under
//! a signed checkpoint, the envelope's anchor:
//!
//! - `cll-checkpoint`: the checkpoint as a tagged COSE_Sign1 with an empty
//!   unprotected header and an attached CBOR claims map (CLL -04). When the
//!   log grew from an earlier checkpoint, its signed `consistency_proof`
//!   proves that its `commitment` extends its `prev_commitment`;
//! - `cll-inclusion-proof`: deterministic CBOR of `[index, inclusion-path]`;
//! - `record-preimage` and `record-header`, under `record_payload/1` only.
//!
//! The MMR hashing (a leaf is MMR -01 `leaf_value` with empty ts-leaf-data, an interior node
//! SHA-256(position || left || right)) comes
//! from `checkpointed-local-log`, the reference implementation of the log;
//! the walks of the pinned MMR revision (`included_root`,
//! `consistent_roots`) are written here from that draft, as the Go and
//! Python implementations write them.
//!
//! Which log key is the right one for a log identity is the relying party's
//! policy ([`LogKeyPolicy`]), not the profile's. Building the material from
//! a log is the responder's business, not this crate's.

use crate::envelope::{AnchorFreshness, Envelope};
use crate::registry::{is_digest, DERIVATION_RECORD_PAYLOAD};
use crate::request::{Derivation, Subject};
use ciborium::Value as C;
use cll::mmr::{height_at, interior_hash, Hash};
use cll::profile01::leaf_value;
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// A checkpoint key the requester trusts for one log, for
/// [`check_history_card_2_with_keys`] and [`KeyDecision::Accept`]: checkpointed-local-log's type.
pub use cll::checkpoint::TrustedKey;

/// `cll-checkpoint`: CLL's own string for the checkpoint's `kind` claim.
pub const KIND_CHECKPOINT: &str = "cll-checkpoint";
/// `cll-inclusion-proof`: the profile's identifier for an MMR inclusion
/// proof (P-31).
pub const KIND_INCLUSION: &str = "cll-inclusion-proof";
/// `record-preimage`: the record as committed, under `record_payload/1`
/// (§6.2.3).
pub const KIND_RECORD_PREIMAGE: &str = "record-preimage";
/// `record-header`: the record's header, under `record_payload/1`, when the
/// record binds it only by commitment (§6.2.3).
pub const KIND_RECORD_HEADER: &str = "record-header";

pub use crate::status::Status;

/// The outcome of the check: a status, the method when it was checked, and
/// a short reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub status: Status,
    /// The pinned drafts and the checks run, set on `Pass`.
    pub method: Option<String>,
    pub detail: String,
}

fn report(status: Status, detail: impl Into<String>) -> Report {
    Report {
        status,
        method: None,
        detail: detail.into(),
    }
}

/// The relying party's answer for a checkpoint key (step 9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyDecision {
    /// The policy accepts this public key for the log identity: 32 octets for
    /// Ed25519 (-19, -8), 1952 for ML-DSA-65 (-49), 2592 for ML-DSA-87 (-50).
    Accept(Vec<u8>),
    /// The policy rejects the key: `FAIL`.
    Reject,
    /// The policy cannot resolve the key's status: `INCONCLUSIVE`.
    Unknown,
    /// The policy excludes the check: `NOT_CHECKED`.
    Excluded,
}

/// Resolves a checkpoint's (`iss`, `sub`, `kid`) to the key the relying
/// party accepts for that log identity as of the checkpoint's `issued_at`.
/// `kid` is the raw key for Ed25519 and the RFC 9679 SHA-256 COSE Key
/// Thumbprint for ML-DSA; the check compares it with the accepted key's.
pub trait LogKeyPolicy {
    fn resolve(&self, iss: &str, sub: &str, kid: &[u8], issued_at: &str) -> KeyDecision;
}

/// The checkpoint's members the procedure uses, read from a well-formed
/// `cll-checkpoint` item.
struct Checkpoint {
    protected: Vec<u8>,
    payload: Vec<u8>,
    signature: Vec<u8>,
    alg: i128,
    crit: bool,
    kid: Vec<u8>,
    iss: String,
    sub: String,
    log_size: u64,
    prev_size: u64,
    issued_at: String,
    commitment: Vec<Hash>,
    prev_commitment: Vec<Hash>,
    /// The `consistency_proof` claim, as carried.
    consistency_proof: Option<C>,
}

/// Run `anchor_inclusion` (profile §6.2.1, steps 1 to 14, with the readings
/// of §6.2.3 under `record_payload/1`) on a parsed envelope. The envelope's
/// own signature and digests are checked first (step 4): material that is
/// not bound to a verified envelope is never checked. Whether the envelope's
/// responder is the one you expected is [`Envelope::verify_for`]'s question,
/// not this one's.
pub fn check_anchor_inclusion(envelope: &Envelope, policy: &dyn LogKeyPolicy) -> Report {
    check_with_held_header(envelope, policy, None)
}

/// [`check_anchor_inclusion`], comparing the record's header with `held`, the
/// one the requester holds, as RFC 8785 text.
pub(crate) fn check_with_held_header(
    envelope: &Envelope,
    policy: &dyn LogKeyPolicy,
    held: Option<&str>,
) -> Report {
    // An envelope of another profile is not checked under this one (§7.3).
    if envelope.profile != crate::envelope::PROFILE {
        return report(Status::NotChecked, "the envelope is not evidence-interop/3");
    }
    // Step 1.
    let payload = matches!(&envelope.derivation, Some(Derivation::Token(t)) if t == DERIVATION_RECORD_PAYLOAD);
    let record = match &envelope.subject {
        Subject::Record(d) if payload || envelope.derivation.is_none() => d,
        _ => {
            return report(
                Status::NotChecked,
                "step 1: no kind in this revision proves this subject or derivation",
            )
        }
    };
    // Step 2.
    if envelope.verification.is_empty() {
        return report(
            Status::NotPresent,
            "step 2: the envelope carries no verification material",
        );
    }
    // Step 3: an unimplemented kind first, then a repeated one, then a
    // missing one.
    const KINDS: [&str; 4] = [
        KIND_CHECKPOINT,
        KIND_INCLUSION,
        KIND_RECORD_PREIMAGE,
        KIND_RECORD_HEADER,
    ];
    let kinds = if payload { &KINDS[..] } else { &KINDS[..2] };
    let mut at = [None; 4];
    if let Some(entry) = envelope
        .verification
        .iter()
        .find(|e| !kinds.contains(&e.kind.as_str()))
    {
        return report(
            Status::NotChecked,
            format!("step 3: kind {:?} is not implemented", entry.kind),
        );
    }
    for (i, entry) in envelope.verification.iter().enumerate() {
        let k = kinds
            .iter()
            .position(|k| *k == entry.kind)
            .expect("every kind is one of these");
        if at[k].replace(i).is_some() {
            return report(
                Status::Fail,
                format!("step 3: kind {:?} appears more than once", entry.kind),
            );
        }
    }
    let required = if payload { 3 } else { 2 };
    if let Some(k) = (0..required).find(|k| at[*k].is_none()) {
        return report(Status::NotPresent, format!("step 3: no {} entry", KINDS[k]));
    }
    let cp_at = at[0].expect("checked just above");
    // Step 4.
    if envelope.verify().is_err() {
        return report(
            Status::NotChecked,
            "step 4: the envelope does not verify, so its material is not checked",
        );
    }
    let item = |k: usize| at[k].map(|i| envelope.verification_content[i].as_slice());
    let (octets, inclusion) = (
        item(0).expect("checked just above"),
        item(1).expect("checked just above"),
    );
    // Step 5.
    if payload {
        let preimage = item(2).expect("checked just above");
        if hex::encode(Sha256::digest(preimage)) != *record {
            return report(
                Status::Fail,
                "step 5: the record-preimage is not the subject record",
            );
        }
    } else if *record != envelope.artifact_digest {
        return report(
            Status::NotChecked,
            "step 5: subject.record is not the artifact's own digest",
        );
    }
    // Step 6.
    if envelope.verification[cp_at].digest != envelope.anchor.digest {
        return report(
            Status::Fail,
            "step 6: the cll-checkpoint entry is not the anchor",
        );
    }
    // Step 7.
    let cp = match read_checkpoint(octets) {
        Ok(cp) => cp,
        Err(why) => return report(Status::Fail, format!("step 7: {why}")),
    };
    // Step 8.
    let alg =
        match cp.alg {
            -19 | -8 | -49 | -50 if !cp.crit => cp.alg as i64,
            _ => return report(
                Status::NotChecked,
                "step 8: only the four algorithms of CLL §4.1 with no critical header are checked",
            ),
        };
    // Step 9.
    if cp.kid.len() != 32 {
        return report(Status::Fail, "step 9: kid is not a 32-octet key identifier");
    }
    let public_key = match policy.resolve(&cp.iss, &cp.sub, &cp.kid, &cp.issued_at) {
        KeyDecision::Accept(key) => key,
        KeyDecision::Reject => {
            return report(
                Status::Fail,
                "step 9: the policy rejects the checkpoint key",
            )
        }
        KeyDecision::Unknown => {
            return report(
                Status::Inconclusive,
                "step 9: the policy cannot resolve the checkpoint key",
            )
        }
        KeyDecision::Excluded => {
            return report(Status::NotChecked, "step 9: the policy excludes the check")
        }
    };
    // Step 10.
    let key = TrustedKey {
        log_id: cp.iss.clone(),
        public_key,
    };
    if key.key_id(alg).as_deref() != Some(cp.kid.as_slice()) {
        return report(
            Status::Fail,
            "step 10: kid is not the identifier of the key the policy gives",
        );
    }
    if !key.verify_signature(
        alg,
        &sig_structure(&cp.protected, &cp.payload),
        &cp.signature,
    ) {
        return report(
            Status::Fail,
            "step 10: the checkpoint signature does not verify",
        );
    }
    // Step 11.
    match &envelope.anchor.freshness {
        Some(AnchorFreshness::Size(n)) if *n != cp.log_size => {
            return report(
                Status::Fail,
                "step 11: anchor.freshness is not the checkpoint's log_size",
            )
        }
        Some(AnchorFreshness::Time(t))
            if Some(t.as_str()) != utc_seconds(&cp.issued_at).as_deref() =>
        {
            return report(
                Status::Fail,
                "step 11: anchor.freshness is not the checkpoint's issued_at",
            )
        }
        _ => {}
    }
    // Step 12.
    if let Err(why) = check_own_consistency(&cp) {
        return report(Status::Fail, format!("step 12: {why}"));
    }
    // Step 13.
    let entry: Hash = match hex::decode(record).ok().and_then(|b| b.try_into().ok()) {
        Some(e) => e,
        None => return report(Status::Fail, "step 13: subject.record is not a digest"),
    };
    if let Err(why) = check_inclusion(&cp.commitment, &entry, inclusion, cp.log_size) {
        return report(Status::Fail, format!("step 13: {why}"));
    }
    let name = match alg {
        -49 => "ML-DSA-65",
        -50 => "ML-DSA-87",
        _ => "Ed25519",
    };
    let mut method = format!("CLL-04 checkpoint ({name}) + MMR-01 inclusion");
    if payload {
        let preimage = item(2).expect("checked just above");
        if let Err(why) = check_payload(preimage, item(3), &envelope.artifact_digest, held) {
            return report(Status::Fail, format!("record_payload/1: {why}"));
        }
        method.push_str(" + record_payload/1");
    }
    // Step 14.
    Report {
        status: Status::Pass,
        method: Some(method),
        detail: "steps 1 to 14".into(),
    }
}

/// The Capsule member that carries the record's Evidence Layer header itself
/// (§6.2.3).
const RECORD_HEADER_MEMBER: &str = "evidence_record_header";

/// A record's header as RFC 8785 text, when it is a JSON object within the
/// profile's data model (§5.2).
pub(crate) fn header_text(header: &Value) -> Option<String> {
    fn within(v: &Value) -> bool {
        match v {
            Value::Number(n) => n.as_u64().is_some_and(|n| n <= MAX_INTEGER),
            Value::Array(a) => a.iter().all(within),
            Value::Object(o) => o.values().all(within),
            _ => true,
        }
    }
    (header.is_object() && within(header))
        .then(|| crate::jcs::to_string(header).ok())
        .flatten()
}

/// Whether the record in `preimage` commits `artifact_digest` as its one
/// payload (§6.2.3). `carried` is the `record-header` item, `held` the header
/// the requester holds, as RFC 8785 text. The record's own digest is the
/// caller's to check.
fn check_payload(
    preimage: &[u8],
    carried: Option<&[u8]>,
    artifact_digest: &str,
    held: Option<&str>,
) -> Result<(), &'static str> {
    // A record may hold numbers §5.2 does not allow; only its members' names
    // must be unambiguous.
    let record = crate::strict_json::decode_json_numbers(preimage)
        .filter(Value::is_object)
        .ok_or("the record-preimage is not one JSON object with no duplicate member")?;
    let committed = record
        .pointer("/model_attestation/compute_attestation/agent_input_digest")
        .and_then(Value::as_str);
    let digest = |text: &str| hex::encode(Sha256::digest(text.as_bytes()));
    let (header, text) = match (record.get(RECORD_HEADER_MEMBER), carried) {
        (Some(_), Some(_)) => {
            return Err("a record-header is carried beside a record that carries its own header")
        }
        (None, None) => {
            return Err(
                "the record does not carry its header and the material has no record-header",
            )
        }
        (Some(inline), None) => {
            let text = header_text(inline).ok_or("the record's header is not a JSON object")?;
            if committed == Some(digest(&text).as_str()) {
                return Err("the record binds its header both by commitment and by carrying it");
            }
            (inline.clone(), text)
        }
        (None, Some(octets)) => {
            let header = crate::strict_json::decode(octets)
                .ok_or("the record-header is not one well-formed JSON object")?;
            let text = header_text(&header)
                .ok_or("the record-header is not one well-formed JSON object")?;
            if committed != Some(digest(&text).as_str()) {
                return Err("the record does not commit the carried record-header");
            }
            (header, text)
        }
    };
    let payload = match header.get("payload_commitments").and_then(Value::as_array) {
        Some(list) if list.len() == 1 => list[0].as_str(),
        _ => return Err("the record's header does not name exactly one payload commitment"),
    };
    if payload != Some(artifact_digest) || !is_digest(artifact_digest) {
        return Err("the artifact is not the payload the record's header commits");
    }
    if held.is_some_and(|held| held != text) {
        return Err("the record's header is not the one the requester holds");
    }
    Ok(())
}

/// The COSE `Signature1` Sig_structure with an empty external AAD
/// (RFC 9052 §4.4).
fn sig_structure(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    let structure = C::Array(vec![
        C::Text("Signature1".into()),
        C::Bytes(protected.to_vec()),
        C::Bytes(Vec::new()),
        C::Bytes(payload.to_vec()),
    ]);
    let mut out = Vec::new();
    ciborium::into_writer(&structure, &mut out).expect("writing to a Vec never fails");
    out
}

/// One CBOR item from `bytes`, with nothing after it.
fn one_item(bytes: &[u8]) -> Result<C, &'static str> {
    let mut reader = bytes;
    let value = crate::det_cbor::decode_value(&mut reader).ok_or("not well-formed CBOR")?;
    if !reader.is_empty() {
        return Err("bytes after the item");
    }
    Ok(value)
}

/// A map's entries. Duplicate keys are refused for the whole item first
/// ([`no_duplicate_keys`]).
fn map_entries(value: &C) -> Result<&[(C, C)], &'static str> {
    match value {
        C::Map(entries) => Ok(entries),
        _ => Err("not a map"),
    }
}

/// True when no map at any depth of `value` repeats a key. Keys compare by
/// their encodings, sorted, so a map of n keys costs n log n.
fn no_duplicate_keys(value: &C) -> bool {
    // `value` was decoded under det_cbor::MAX_NESTING, so the walk is bounded.
    match value {
        C::Map(entries) => {
            let mut keys: Vec<Vec<u8>> = entries
                .iter()
                .map(|(k, _)| {
                    let mut out = Vec::new();
                    ciborium::into_writer(k, &mut out).expect("writing to a Vec never fails");
                    out
                })
                .collect();
            keys.sort_unstable();
            keys.windows(2).all(|w| w[0] != w[1])
                && entries
                    .iter()
                    .all(|(k, v)| no_duplicate_keys(k) && no_duplicate_keys(v))
        }
        C::Array(items) => items.iter().all(no_duplicate_keys),
        C::Tag(_, inner) => no_duplicate_keys(inner),
        _ => true,
    }
}

/// One CBOR item with no duplicate map key at any depth.
fn one_item_unique(bytes: &[u8]) -> Result<C, &'static str> {
    let value = one_item(bytes)?;
    if !no_duplicate_keys(&value) {
        Err("a map with a duplicate key")
    } else if has_float(&value) {
        // Outside the profile's data model (§5.2), as Python and Go read it.
        Err("a floating-point value")
    } else {
        Ok(value)
    }
}

fn has_float(value: &C) -> bool {
    match value {
        C::Float(_) => true,
        C::Array(items) => items.iter().any(has_float),
        C::Map(entries) => entries.iter().any(|(k, v)| has_float(k) || has_float(v)),
        C::Tag(_, inner) => has_float(inner),
        _ => false,
    }
}

fn int_key(entries: &[(C, C)], label: i128) -> Option<&C> {
    entries.iter().find_map(|(k, v)| match k {
        C::Integer(i) if i128::from(*i) == label => Some(v),
        _ => None,
    })
}

fn text_key<'a>(entries: &'a [(C, C)], name: &str) -> Option<&'a C> {
    entries.iter().find_map(|(k, v)| match k {
        C::Text(t) if t == name => Some(v),
        _ => None,
    })
}

fn uint(value: Option<&C>) -> Option<u64> {
    match value {
        Some(C::Integer(i)) => u64::try_from(*i).ok(),
        _ => None,
    }
}

/// Step 7: decode a `cll-checkpoint` item, refusing every form the
/// procedure calls `FAIL`.
fn read_checkpoint(octets: &[u8]) -> Result<Checkpoint, &'static str> {
    let C::Tag(18, inner) = one_item_unique(octets)? else {
        return Err("not a tag 18 COSE_Sign1");
    };
    let C::Array(parts) = *inner else {
        return Err("not a four-element array");
    };
    let [C::Bytes(protected), unprotected, payload, C::Bytes(signature)] = parts.as_slice() else {
        return Err("not a four-element array of the COSE_Sign1 types");
    };
    if !map_entries(unprotected)?.is_empty() {
        return Err("the unprotected header is not empty");
    }
    let C::Bytes(payload) = payload else {
        return Err("the payload is detached or not a byte string");
    };
    let header = one_item_unique(protected)?;
    let header = map_entries(&header)?;
    let alg = match int_key(header, 1) {
        Some(C::Integer(i)) => i128::from(*i),
        _ => return Err("the protected header lacks alg"),
    };
    let kid = match int_key(header, 4) {
        Some(C::Bytes(k)) => k.clone(),
        _ => return Err("the protected header lacks kid"),
    };
    let claims = int_key(header, 15).ok_or("the protected header lacks CWT_Claims")?;
    let claims = map_entries(claims)?;
    let (Some(C::Text(iss)), Some(C::Text(sub))) = (int_key(claims, 1), int_key(claims, 2)) else {
        return Err("CWT_Claims lacks iss or sub");
    };
    let body = one_item_unique(payload)?;
    let body = map_entries(&body)?;
    if !matches!(text_key(body, "kind"), Some(C::Text(k)) if k == KIND_CHECKPOINT) {
        return Err("the kind claim is not cll-checkpoint");
    }
    let profile_int = |name: &str| uint(text_key(body, name)).filter(|n| *n <= MAX_INTEGER);
    let log_size = profile_int("log_size").ok_or("log_size is not a profile integer")?;
    let prev_size = profile_int("prev_size").ok_or("prev_size is not a profile integer")?;
    if prev_size > log_size {
        return Err("prev_size exceeds log_size");
    }
    let issued_at = match text_key(body, "issued_at") {
        Some(C::Text(t)) if utc_seconds(t).is_some() => t.clone(),
        _ => return Err("issued_at is not an RFC 3339 text string"),
    };
    if !complete(log_size) || !complete(prev_size) {
        return Err("log_size or prev_size is not a complete MMR size");
    }
    if let Some(count) = text_key(body, "leaf_count") {
        if uint(Some(count)) != Some(leaf_count(log_size)) {
            return Err("leaf_count is not the number of entries at log_size");
        }
    }
    let commitment = peak_list(text_key(body, "commitment"), log_size)?;
    let prev_commitment = peak_list(text_key(body, "prev_commitment"), prev_size)?;
    Ok(Checkpoint {
        protected: protected.clone(),
        payload: payload.clone(),
        signature: signature.clone(),
        alg,
        crit: int_key(header, 2).is_some(),
        kid,
        iss: iss.clone(),
        sub: sub.clone(),
        log_size,
        prev_size,
        issued_at,
        commitment,
        prev_commitment,
        consistency_proof: text_key(body, "consistency_proof").cloned(),
    })
}

/// Whether `size` nodes are a whole MMR: the next node is a leaf.
fn complete(size: u64) -> bool {
    index_height(size) == 0
}

/// The number of leaves in an MMR of `size` nodes, a complete size: a peak at
/// height g covers 2^g of them.
fn leaf_count(size: u64) -> u64 {
    match size {
        0 => 0,
        _ => peak_indices(size - 1)
            .iter()
            .map(|peak| 1u64 << index_height(*peak))
            .sum(),
    }
}

/// A commitment at `size` nodes: the 32-octet peaks concatenated tallest
/// first, with no framing (CLL §4.2). The size fixes their number.
fn peak_list(value: Option<&C>, size: u64) -> Result<Vec<Hash>, &'static str> {
    let Some(C::Bytes(raw)) = value else {
        return Err("a commitment is not a byte string");
    };
    let count = match size {
        0 => 0,
        _ => peak_indices(size - 1).len(),
    };
    if raw.len() != 32 * count {
        return Err("a commitment is not 32 octets for each peak of its size");
    }
    Ok(raw.as_chunks::<32>().0.to_vec())
}

/// Step 12: the checkpoint's own `consistency_proof` (CLL §4.4 steps 6 to 8).
fn check_own_consistency(cp: &Checkpoint) -> Result<(), &'static str> {
    if cp.prev_size == 0 || cp.prev_size == cp.log_size {
        if cp.consistency_proof.is_some() {
            return Err(
                "consistency_proof is present where the log did not grow from an earlier checkpoint",
            );
        }
        if cp.prev_size == cp.log_size && cp.commitment != cp.prev_commitment {
            return Err("commitment differs from prev_commitment at one size");
        }
        return Ok(());
    }
    let Some(C::Bytes(proof)) = &cp.consistency_proof else {
        return Err("consistency_proof is absent or is not a byte string");
    };
    check_consistency_proof(
        cp.prev_size,
        &cp.prev_commitment,
        cp.log_size,
        &cp.commitment,
        proof,
    )
}

/// An RFC 3339 date-time (`date-time` of RFC 3339 §5.6, `T`/`Z` in either
/// case) converted to UTC with any fraction dropped, in the profile's form
/// (`YYYY-MM-DDTHH:MM:SSZ`), or `None` when it is not one. A leap second
/// (`:60`) names the instant after second 59, as the Python reference reads
/// it.
fn utc_seconds(text: &str) -> Option<String> {
    let b = text.as_bytes();
    let digits = |range: std::ops::Range<usize>| -> Option<i64> {
        let part = b.get(range)?;
        if part.is_empty() || !part.iter().all(u8::is_ascii_digit) {
            return None;
        }
        part.iter()
            .try_fold(0i64, |n, d| Some(n * 10 + i64::from(d - b'0')))
    };
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let second = digits(17..19)?;
    if second > 60 {
        return None;
    }
    let mut at = 19;
    if b.get(at) == Some(&b'.') {
        let n = b[at + 1..]
            .iter()
            .take_while(|c| c.is_ascii_digit())
            .count();
        if n == 0 {
            return None;
        }
        at += 1 + n;
    }
    let offset_seconds = match &b[at..] {
        [b'Z' | b'z'] => 0,
        [sign @ (b'+' | b'-'), _, _, b':', _, _] => {
            let (hours, minutes) = (digits(at + 1..at + 3)?, digits(at + 4..at + 6)?);
            if hours > 23 || minutes > 59 {
                return None;
            }
            let magnitude = hours * 3600 + minutes * 60;
            if *sign == b'+' {
                magnitude
            } else {
                -magnitude
            }
        }
        _ => return None,
    };
    let base = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        digits(0..4)?,
        digits(5..7)?,
        digits(8..10)?,
        digits(11..13)?,
        digits(14..16)?,
        second.min(59)
    );
    if base.starts_with("0000") {
        return None;
    }
    let instant = crate::time::parse_utc(&base)?;
    format_utc(instant.seconds + i64::from(second == 60) - offset_seconds)
}

/// Seconds since the epoch in the profile's time form.
fn format_utc(seconds: i64) -> Option<String> {
    let days = seconds.div_euclid(86_400);
    let secs = seconds.rem_euclid(86_400);
    // Civil date from days since 1970-01-01 (Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    if !(1..=9999).contains(&year) {
        return None;
    }
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    ))
}

/// The most nodes any proof list may hold: no MMR the profile can address
/// has more peaks or a longer path.
const MAX_PROOF_NODES: usize = 64;

/// The greatest node height in an MMR whose indices are profile integers
/// (below 2^53). A longer path names no node of such an MMR.
const MAX_MMR_HEIGHT: u64 = 52;

/// The largest profile integer.
const MAX_INTEGER: u64 = (1 << 53) - 1;

fn index_height(index: u64) -> u64 {
    u64::from(height_at(index))
}

fn path_fits(index: u64, len: usize) -> bool {
    index <= MAX_INTEGER && index_height(index) + len as u64 <= MAX_MMR_HEIGHT
}

/// MMR -01 `included_root` (§6.2): the root reached from the node at
/// zero-based `index` by `path`. Callers check [`path_fits`] first.
fn included_root(mut index: u64, node: Hash, path: &[Hash]) -> Hash {
    let mut root = node;
    for (g, sibling) in (index_height(index)..).zip(path) {
        if index_height(index + 1) > g {
            index += 1;
            root = interior_hash(sibling, &root, index);
        } else {
            index += 2 << g;
            root = interior_hash(&root, sibling, index);
        }
    }
    root
}

/// MMR -01 `peaks` (§10.2): the zero-based indices of the peaks of the MMR
/// whose last node is at `last`.
fn peak_indices(last: u64) -> Vec<u64> {
    let mut out = Vec::new();
    let mut peak = 0u64;
    let mut size = last + 1;
    while size > 0 {
        let highest = (1u64 << (63 - (size + 1).leading_zeros())) - 1;
        peak += highest;
        out.push(peak - 1);
        size -= highest;
    }
    out
}

/// MMR -01 `consistent_roots` (§8.1.1): the peaks of the MMR of `new_size`
/// nodes that commit `old_peaks`, the peaks of the MMR of `old_size` nodes,
/// given each old peak's consistency path. The proof must have exactly the
/// shape the two sizes imply: an old peak above the split is a peak of the
/// later MMR and has an empty path; every other one reaches the peak at the
/// split height, by a path of that length difference, and all of those reach
/// the same value. Equal sizes are accepted, with every path empty; the caller
/// decides whether a proof between equal sizes is allowed.
fn consistent_roots(
    old_size: u64,
    new_size: u64,
    old_peaks: &[Hash],
    paths: &[Vec<Hash>],
) -> Result<Vec<Hash>, &'static str> {
    if old_size == 0
        || old_size > new_size
        || new_size > MAX_INTEGER
        || !complete(old_size)
        || !complete(new_size)
    {
        return Err("the tree sizes are not two complete MMR sizes in order");
    }
    let indices = peak_indices(old_size - 1);
    if indices.len() != paths.len() || indices.len() != old_peaks.len() {
        return Err("the proof does not match the earlier commitment");
    }
    // One more than the split, the highest bit on which the leaf counts
    // differ; 0 when they are equal.
    let above = u64::from(64 - (leaf_count(old_size) ^ leaf_count(new_size)).leading_zeros());
    let mut roots: Vec<Hash> = Vec::new();
    let mut merged: Option<Hash> = None;
    for ((index, path), peak) in indices.iter().zip(paths).zip(old_peaks) {
        let height = index_height(*index);
        if path.len() as u64 != above.saturating_sub(height + 1) {
            return Err("a consistency path does not have the length the tree sizes imply");
        }
        if height >= above {
            roots.push(*peak);
            continue;
        }
        let root = included_root(*index, *peak, path);
        match merged {
            None => {
                merged = Some(root);
                roots.push(root);
            }
            Some(first) if first != root => {
                return Err("consistency paths to one peak reach different values")
            }
            Some(_) => {}
        }
    }
    Ok(roots)
}

/// The zero-based MMR node index of zero-based leaf `leaf`, or `None` when it
/// is not a profile integer.
fn leaf_node_index(leaf: u64) -> Option<u64> {
    let index = leaf.checked_mul(2)? - u64::from(leaf.count_ones());
    (index <= MAX_INTEGER).then_some(index)
}

fn encode_cbor(value: &C) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out).expect("writing to a Vec never fails");
    out
}

fn hash_list(nodes: &[Hash]) -> C {
    C::Array(nodes.iter().map(|n| C::Bytes(n.to_vec())).collect())
}

/// The `cll-inclusion-proof` octets for zero-based leaf `leaf` and its
/// inclusion path (the siblings from the leaf up to its peak): deterministic
/// CBOR of `[MMR node index, inclusion-path]` (profile §6.2.1). This encodes
/// a path a log already computed; computing it is the log's. `None` when the
/// leaf's node index is not a profile integer or the path is longer than any
/// MMR can have.
pub fn encode_inclusion_proof(leaf: u64, path: &[Hash]) -> Option<Vec<u8>> {
    let index = leaf_node_index(leaf)?;
    if !path_fits(index, path.len()) {
        return None;
    }
    Some(encode_cbor(&C::Array(vec![
        C::Integer(index.into()),
        hash_list(path),
    ])))
}

/// The consistency proof octets proving that the MMR of `old_size`
/// nodes, whose peaks are `old_peaks`, extends to the MMR of `new_size` nodes
/// whose peaks are `new_peaks`, given each old peak's path into the new MMR:
/// deterministic CBOR of `[tree-size-1, tree-size-2, consistency-paths,
/// right-peaks]` (profile §6.2.1; MMR §6). `None` when the paths do not
/// reach `new_peaks`, so no such proof exists.
pub fn encode_consistency_proof(
    old_size: u64,
    new_size: u64,
    old_peaks: &[Hash],
    paths: &[Vec<Hash>],
    new_peaks: &[Hash],
) -> Option<Vec<u8>> {
    if old_size == 0
        || old_size > new_size
        || new_size > MAX_INTEGER
        || old_peaks.len() != paths.len()
        || paths.len() > MAX_PROOF_NODES
        || new_peaks.len() > MAX_PROOF_NODES
    {
        return None;
    }
    let roots = consistent_roots(old_size, new_size, old_peaks, paths).ok()?;
    if roots.len() > new_peaks.len() || roots[..] != new_peaks[..roots.len()] {
        return None;
    }
    let octets = encode_cbor(&C::Array(vec![
        C::Integer(old_size.into()),
        C::Integer(new_size.into()),
        C::Array(paths.iter().map(|p| hash_list(p)).collect()),
        hash_list(&new_peaks[roots.len()..]),
    ]));
    check_consistency(old_peaks, new_peaks, &octets).ok()?;
    Some(octets)
}

/// A deterministic-CBOR proof's list of 32-octet byte strings.
fn hashes(value: &C) -> Option<Vec<Hash>> {
    let C::Array(items) = value else {
        return None;
    };
    if items.len() > MAX_PROOF_NODES {
        return None;
    }
    items
        .iter()
        .map(|item| match item {
            C::Bytes(b) => <Hash>::try_from(b.as_slice()).ok(),
            _ => None,
        })
        .collect()
}

fn proof_parts(octets: &[u8], n: usize) -> Result<Vec<C>, &'static str> {
    crate::det_cbor::check_reply(octets).map_err(|_| "not deterministic CBOR")?;
    match one_item(octets)? {
        C::Array(parts) if parts.len() == n => Ok(parts),
        _ => Err("not the proof's array"),
    }
}

/// Step 13: `entry` is a leaf of the MMR of `log_size` nodes whose inclusion
/// path reaches one of `peaks`.
fn check_inclusion(
    peaks: &[Hash],
    entry: &Hash,
    octets: &[u8],
    log_size: u64,
) -> Result<(), &'static str> {
    let parts = proof_parts(octets, 2)?;
    let index = uint(Some(&parts[0])).ok_or("malformed")?;
    let path = hashes(&parts[1]).ok_or("malformed")?;
    if index_height(index) != 0 {
        return Err("the index is not a leaf");
    }
    if index >= log_size {
        return Err("the index is not below log_size");
    }
    if !path_fits(index, path.len()) {
        return Err("the path is longer than any MMR can have");
    }
    let leaf = leaf_value(index, &[], entry).map_err(|_| "the index is not a node of any MMR")?;
    let root = included_root(index, leaf, &path);
    if peaks.contains(&root) {
        Ok(())
    } else {
        Err("the path reaches no peak of the checkpoint")
    }
}

/// Whether `octets`, deterministic CBOR of `[tree-size-1, tree-size-2,
/// consistency-paths, right-peaks]` (profile §6.2.1 step 12),
/// proves that the MMR of `to_size` nodes with peaks `to_peaks` extends the
/// one of `from_size` nodes with peaks `from_peaks`. The proof's own sizes
/// must be those two; otherwise the check is the one `check_anchor_inclusion`
/// runs at step 12 (deterministic CBOR, the size and path limits, and the
/// peaks re-derived). For a reader that holds both checkpoints itself, such
/// as one checking a chain of checkpoints.
pub fn check_consistency_proof(
    from_size: u64,
    from_peaks: &[Hash],
    to_size: u64,
    to_peaks: &[Hash],
    octets: &[u8],
) -> Result<(), &'static str> {
    let parts = proof_parts(octets, 4)?;
    let (Some(from), Some(to)) = (uint(Some(&parts[0])), uint(Some(&parts[1]))) else {
        return Err("malformed");
    };
    if from != from_size || to != to_size {
        return Err("the proof is between other sizes");
    }
    check_consistency(from_peaks, to_peaks, octets)
}

/// Step 12: `new_peaks` extends `old_peaks` by the consistency proof.
fn check_consistency(
    old_peaks: &[Hash],
    new_peaks: &[Hash],
    octets: &[u8],
) -> Result<(), &'static str> {
    let parts = proof_parts(octets, 4)?;
    let size1 = uint(Some(&parts[0])).ok_or("malformed")?;
    let size2 = uint(Some(&parts[1])).ok_or("malformed")?;
    let C::Array(raw_paths) = &parts[2] else {
        return Err("malformed");
    };
    let right = hashes(&parts[3]).ok_or("malformed")?;
    if size1 == 0 || size1 > size2 || size2 > MAX_INTEGER || raw_paths.len() > MAX_PROOF_NODES {
        return Err("malformed");
    }
    let paths = raw_paths
        .iter()
        .map(hashes)
        .collect::<Option<Vec<_>>>()
        .ok_or("malformed")?;
    let mut roots = consistent_roots(size1, size2, old_peaks, &paths)?;
    let new_count = peak_indices(size2 - 1).len();
    if right.len() + roots.len() != new_count {
        return Err("the proof has the wrong number of right peaks");
    }
    roots.extend(right);
    if roots == new_peaks {
        Ok(())
    } else {
        Err("the proof does not reach the checkpoint's commitment")
    }
}

/// A lowercase hex text string's octets.
fn lower_hex(value: &serde_json::Value) -> Option<Vec<u8>> {
    let text = value.as_str()?;
    if text.len() % 2 != 0
        || !text
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return None;
    }
    hex::decode(text).ok()
}

struct CardEntry<'a> {
    position: u64,
    checkpoint: Vec<u8>,
    receipts: &'a [serde_json::Value],
    proof: Option<Vec<u8>>,
}

/// The card's window and entries, or `None` when the card or an entry is
/// not the maps and types of ER -03 §8.1.2. Members a profile adds are
/// ignored.
fn read_card(card: &serde_json::Value) -> Option<(u64, Vec<CardEntry<'_>>)> {
    let uint = |v: Option<&serde_json::Value>| v?.as_u64().filter(|n| *n <= MAX_INTEGER);
    let map = card.as_object()?;
    let window = uint(map.get("window"))?;
    let history = map.get("history")?.as_array()?;
    let mut entries = Vec::with_capacity(history.len());
    for raw in history {
        let e = raw.as_object()?;
        let proof = match e.get("consistency_from_previous")? {
            serde_json::Value::Null => None,
            other => Some(lower_hex(other)?),
        };
        entries.push(CardEntry {
            position: uint(e.get("position"))?,
            checkpoint: lower_hex(e.get("checkpoint")?)?,
            receipts: e.get("receipts")?.as_array()?,
            proof,
        });
    }
    Some((window, entries))
}

/// Whether `receipt` is a `{checkpoint, witness, sig}` receipt over SHA-256
/// of `checkpoint`, signed by `witness` over UTF-8 of JCS of `{checkpoint,
/// witness}`: the form `history-card-2.json` fixes for its vectors.
fn receipt_covers(receipt: &serde_json::Value, checkpoint: &[u8]) -> bool {
    let Some(map) = receipt.as_object() else {
        return false;
    };
    if map.len() != 3 {
        return false;
    }
    let (Some(covered), Some(witness), Some(key), Some(sig)) = (
        map.get("checkpoint").and_then(|v| v.as_str()),
        map.get("witness").and_then(|v| v.as_str()),
        map.get("witness").and_then(lower_hex),
        map.get("sig").and_then(lower_hex),
    ) else {
        return false;
    };
    if covered != hex::encode(Sha256::digest(checkpoint)) {
        return false;
    }
    let (Ok(key), Ok(sig)) = (
        <[u8; 32]>::try_from(key.as_slice()),
        <[u8; 64]>::try_from(sig.as_slice()),
    ) else {
        return false;
    };
    let Ok(key) = VerifyingKey::from_bytes(&key) else {
        return false;
    };
    let body = serde_json::json!({"checkpoint": covered, "witness": witness});
    let Ok(text) = crate::jcs::to_string(&body) else {
        return false;
    };
    key.verify_strict(text.as_bytes(), &Signature::from_bytes(&sig))
        .is_ok()
}

/// Check `card`, the result map of a `history_card/2` in Checkpointed Local
/// Log form (hex `cll-checkpoint` statements and consistency proof
/// octets), against `anchor`, SHA-256 of the octets of the checkpoint the
/// response resolved, and the log keys the requester accepts for the
/// stream (lowercase hex). `None` when every check of ER -03 §8.1.2
/// "Verifying" passes, else the first finding of
/// [`crate::history_card::FINDINGS`]: `card_malformed`, then checks 1 to 7
/// in order.
///
/// A checkpoint verifies here only as EdDSA (-8) under its own `kid`, a
/// 32-octet Ed25519 key listed in `log_keys`. For ML-DSA-65 (-49), ML-DSA-87
/// (-50) and Ed25519 (-19) checkpoints, use
/// [`check_history_card_2_with_keys`].
pub fn check_history_card_2(
    card: &serde_json::Value,
    anchor: &str,
    log_keys: &[String],
) -> Option<&'static str> {
    check_card(card, anchor, |cp| {
        cp.alg == -8
            && !cp.crit
            && cp.kid.len() == 32
            && log_keys.contains(&hex::encode(&cp.kid))
            && match (
                <[u8; 32]>::try_from(cp.kid.as_slice())
                    .ok()
                    .and_then(|k| VerifyingKey::from_bytes(&k).ok()),
                <[u8; 64]>::try_from(cp.signature.as_slice()),
            ) {
                (Some(key), Ok(sig)) => key
                    .verify_strict(
                        &sig_structure(&cp.protected, &cp.payload),
                        &Signature::from_bytes(&sig),
                    )
                    .is_ok(),
                _ => false,
            }
    })
}

/// [`check_history_card_2`] under checkpoint keys the requester trusts, each
/// for one log: Ed25519 (-8, -19), ML-DSA-65 (-49) or ML-DSA-87 (-50).
///
/// A checkpoint verifies only under a key whose `log_id` is the checkpoint's
/// CWT `iss` and whose identifier under the checkpoint's `alg`
/// ([`TrustedKey::key_id`]: the raw key for Ed25519, the RFC 9679 SHA-256
/// COSE Key Thumbprint for ML-DSA) is its `kid`, and whose signature over the
/// COSE Sig_structure holds ([`TrustedKey::verify_signature`]). A checkpoint
/// with `crit`, of any other algorithm, or under no such key is
/// `checkpoint_invalid`. Give only the keys accepted for the card's stream
/// (ER §8.1.2 check 4: the deployment's evidence mechanism); an empty slice
/// trusts nothing.
///
/// The checkpoint is in the profile's form (interop profile §6.2.1), CLL
/// -04's: each commitment the peaks concatenated. The CLL -01 form, a CBOR
/// array of the peaks, is `checkpoint_invalid`.
pub fn check_history_card_2_with_keys(
    card: &serde_json::Value,
    anchor: &str,
    keys: &[TrustedKey],
) -> Option<&'static str> {
    check_card(card, anchor, |cp| {
        let Ok(alg) = i64::try_from(cp.alg) else {
            return false;
        };
        if cp.crit {
            return false;
        }
        let to_be_signed = sig_structure(&cp.protected, &cp.payload);
        keys.iter().any(|key| {
            key.log_id == cp.iss
                && key.key_id(alg).as_deref() == Some(cp.kid.as_slice())
                && key.verify_signature(alg, &to_be_signed, &cp.signature)
        })
    })
}

/// Whether `cur` may be listed after `earlier` (ER -05 §8.1.2 check 4): it is none
/// of those signed checkpoints again (the same protected header and payload
/// octets), and one with the log size of the checkpoint before it names that
/// size and commitment as its predecessor.
fn succeeds(earlier: &[Checkpoint], cur: &Checkpoint) -> bool {
    let Some(prev) = earlier.last() else {
        return true;
    };
    !earlier
        .iter()
        .any(|cp| cp.protected == cur.protected && cp.payload == cur.payload)
        && (cur.log_size != prev.log_size
            || (cur.prev_size == prev.log_size && cur.prev_commitment == prev.commitment))
}

/// The checks of ER -03 §8.1.2 "Verifying" on `card`, with `verified`
/// deciding whether each well-formed checkpoint's signature is accepted.
fn check_card(
    card: &serde_json::Value,
    anchor: &str,
    verified: impl Fn(&Checkpoint) -> bool,
) -> Option<&'static str> {
    use crate::history_card::{positions, MAX_WINDOW};
    let Some((window, entries)) = read_card(card) else {
        return Some("card_malformed");
    };
    if !(1..=MAX_WINDOW).contains(&window) {
        return Some("window_out_of_range");
    }
    let listed: Vec<u64> = entries.iter().map(|e| e.position).collect();
    if listed.first() != Some(&0) || listed.windows(2).any(|w| w[1] <= w[0]) {
        return Some("positions_not_increasing_from_zero");
    }
    let expected = positions(*listed.last()?, window);
    if expected.iter().any(|p| !listed.contains(p)) {
        return Some("position_missing");
    }
    if listed.len() != expected.len() {
        return Some("position_unexpected");
    }

    let mut checkpoints: Vec<Checkpoint> = Vec::with_capacity(entries.len());
    for e in &entries {
        let Ok(cp) = read_checkpoint(&e.checkpoint) else {
            return Some("checkpoint_invalid");
        };
        if !verified(&cp) || check_own_consistency(&cp).is_err() {
            return Some("checkpoint_invalid");
        }
        if checkpoints.is_empty() && cp.prev_size != 0 {
            return Some("first_checkpoint_has_predecessor");
        }
        if checkpoints
            .last()
            .is_some_and(|prev| cp.log_size < prev.log_size)
        {
            return Some("checkpoint_shrinks");
        }
        if !succeeds(&checkpoints, &cp) {
            return Some("checkpoint_not_successor");
        }
        checkpoints.push(cp);
    }

    for (i, e) in entries.iter().enumerate() {
        match (i, &e.proof) {
            (0, None) => continue,
            (0, Some(_)) | (_, None) => return Some("proof_invalid"),
            (_, Some(octets)) => {
                let (prev, cur) = (&checkpoints[i - 1], &checkpoints[i]);
                if check_consistency_proof(
                    prev.log_size,
                    &prev.commitment,
                    cur.log_size,
                    &cur.commitment,
                    octets,
                )
                .is_err()
                {
                    return Some("proof_invalid");
                }
            }
        }
    }

    if entries
        .iter()
        .any(|e| !e.receipts.iter().all(|r| receipt_covers(r, &e.checkpoint)))
    {
        return Some("receipt_invalid");
    }

    if hex::encode(Sha256::digest(&entries.last()?.checkpoint)) != anchor {
        return Some("anchor_mismatch");
    }
    None
}

#[cfg(test)]
mod tests {
    #[test]
    fn nesting_is_read_to_128_levels() {
        // Arrays nested n deep around an empty array: n + 1 levels.
        let nested = |n: usize| [vec![0x81u8; n], vec![0x80]].concat();
        assert!(one_item_unique(&nested(127)).is_ok());
        assert_eq!(one_item_unique(&nested(128)), Err("not well-formed CBOR"));
        assert_eq!(
            one_item_unique(&nested(10_000)),
            Err("not well-formed CBOR")
        );
    }

    use super::*;

    #[test]
    fn mmr_walks_match_the_pinned_draft() {
        // The MMR draft's eleven-node example: peaks of the MMR ending at index 10
        // are 6, 9, 10; index 7 is a leaf, 6 has height 2.
        assert_eq!(peak_indices(10), vec![6, 9, 10]);
        assert_eq!(peak_indices(0), vec![0]);
        assert_eq!(index_height(7), 0);
        assert_eq!(index_height(6), 2);
        assert_eq!(index_height(13), 2);
    }

    #[test]
    fn utc_seconds_normalises_offsets_and_fractions() {
        assert_eq!(
            utc_seconds("2026-10-15T00:00:00Z").as_deref(),
            Some("2026-10-15T00:00:00Z")
        );
        assert_eq!(
            utc_seconds("2026-10-15T00:00:00.999Z").as_deref(),
            Some("2026-10-15T00:00:00Z")
        );
        assert_eq!(
            utc_seconds("2026-10-15T01:30:00+01:30").as_deref(),
            Some("2026-10-15T00:00:00Z")
        );
        assert_eq!(
            utc_seconds("2026-10-14T23:00:00-01:00").as_deref(),
            Some("2026-10-15T00:00:00Z")
        );
        assert_eq!(utc_seconds("2026-10-15 00:00:00Z"), None);
        assert_eq!(utc_seconds("yesterday"), None);
    }
}
