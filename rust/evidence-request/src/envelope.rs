//! The artifact response in the interop profile's form: the signed envelope
//! of `evidence-interop/0` (the repository's `spec/interop-profile-v0.md`
//! §6.2, identifier [`PROFILE`]).
//!
//! -00 says what an artifact response carries (§4.1) but fixes no members
//! and no signature profile for it (ambiguity A12). The profile fixes them,
//! and this module follows it, as the Go (`go/evidencerequest`) and Python
//! (`agent_action_capsule.evidence_request`) implementations do:
//!
//! - The signed members are `profile`, `request_digest`, `subject`,
//!   `derivation` (when present), `anchor` (`{digest}` and, under
//!   `min_freshness`, `freshness`), `artifact_digest`, `verification` (when
//!   there is material: `{kind, digest}` per item), `responder` and
//!   `issued_at`. `sig` is Ed25519 by `responder` over RFC 8785 of those
//!   members ([`Envelope::signing_body`]), the same bytes in either binding.
//! - `artifact` and `verification_content` travel beside the signed members.
//!   Their SHA-256 digests are what is signed.
//! - In the JSON binding the reply is RFC 8785 JSON with byte strings as
//!   unpadded base64url. In the CBOR binding it is core deterministic CBOR
//!   (RFC 8949 §4.2.1) with byte strings ([`Envelope::encode`]).
//!
//! [`sign`] builds and signs one, refusing an envelope the profile does not
//! allow. [`parse_reply`] reads a reply as carried. [`Envelope::verify`]
//! checks the signature and the digests under the envelope's own key.
//! **To accept an envelope as the answer to your request, use
//! [`Envelope::verify_for`]**: it also requires the responder key you
//! expected, your request's digest and the profile identifier.
//!
//! Checking the verification material itself (the Checkpointed Local Log
//! kinds, profile §6.2.1) is the `cll` feature's
//! [`crate::cll_material`]. Building an artifact from a store or a log is the
//! responder's business, not this crate's.

use crate::digest::request_digest;
use crate::registry::{is_digest, Reason};
use crate::request::{Derivation, Subject};
use crate::time::parse_utc;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

/// The profile identifier an envelope carries by default (profile §3.1):
/// `evidence-interop/0`, frozen.
pub const PROFILE: &str = "evidence-interop/0";

/// `evidence-interop/1` (`spec/interop-profile-v1.md`): ER -02 and its two
/// refusal reasons. Its envelope is the same.
pub const PROFILE_V1: &str = "evidence-interop/1";

/// `evidence-interop/2` (`spec/interop-profile-v2.md`): `/1` with a refusal
/// whose signature also covers its `policy_digest` (v2 §6.3, P-69; see
/// [`crate::refusal::sign_with_profile`]). Its envelope is the same.
pub const PROFILE_V2: &str = "evidence-interop/2";

/// Every identifier whose envelope this module reads.
pub const PROFILES: [&str; 3] = [PROFILE, PROFILE_V1, PROFILE_V2];

/// The refusal reasons registered under `profile` (each revision's §9.1):
/// /0 pins ER -01 and its eight, /1 and /2 pin ER -02 and its ten. A refusal
/// carries no profile, so read it under the identifier its request asked
/// for (v1 §6.3). For an identifier this crate does not implement, every
/// token of those it does: the ten.
pub fn refusal_reasons(profile: &str) -> &'static [Reason] {
    match profile {
        PROFILE => &Reason::ALL[..8],
        _ => &Reason::ALL[..],
    }
}

/// The reply member that carries witness Receipts beside an envelope. No
/// signature covers it, and verification ignores it (ER -05, Signing Input;
/// profile §6.2.2): each Receipt has to be checked on its own.
pub const WITNESS_RECEIPTS: &str = "witness_receipts";

/// The largest integer the profile's data model holds exactly: 2^53 - 1.
const MAX_INTEGER: u64 = (1 << 53) - 1;

/// What the resolved anchor attains, in the type the request's
/// `min_freshness` used (profile §6.2; -00 §4.1 item 2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnchorFreshness {
    /// A log size.
    Size(u64),
    /// A time in the profile's form, `YYYY-MM-DDTHH:MM:SSZ` (§5.2).
    Time(String),
}

/// The resolved coverage anchor an envelope names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Anchor {
    /// SHA-256 of the anchor, 64 lowercase hex.
    pub digest: String,
    /// Present only under `min_freshness`.
    pub freshness: Option<AnchorFreshness>,
}

impl Anchor {
    fn to_value(&self) -> Value {
        let mut out = Map::new();
        out.insert("digest".into(), json!(self.digest));
        match &self.freshness {
            Some(AnchorFreshness::Size(n)) => {
                out.insert("freshness".into(), json!(n));
            }
            Some(AnchorFreshness::Time(t)) => {
                out.insert("freshness".into(), json!(t));
            }
            None => {}
        }
        Value::Object(out)
    }
}

/// One item of verification material, named by its kind and the SHA-256 of
/// its octets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationEntry {
    pub kind: String,
    pub digest: String,
}

/// The signed artifact response (profile §6.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub profile: String,
    pub request_digest: String,
    pub subject: Subject,
    pub derivation: Option<Derivation>,
    pub anchor: Anchor,
    pub artifact_digest: String,
    pub verification: Vec<VerificationEntry>,
    /// The responder's Ed25519 public key, 64 lowercase hex.
    pub responder: String,
    pub issued_at: String,
    /// The signature, 128 lowercase hex.
    pub sig: String,
    pub artifact: Vec<u8>,
    /// The octets of each verification item, in the order of
    /// `verification`.
    pub verification_content: Vec<Vec<u8>>,
}

/// A subject as its wire map (-00 §3.1; A1, A6).
pub fn subject_value(subject: &Subject) -> Value {
    match subject {
        Subject::FullHistory => json!({"full_history": null}),
        Subject::Checkpoints => json!({"checkpoints": null}),
        Subject::CheckpointRange(a, b) => json!({ "checkpoint_range": [a, b] }),
        Subject::Record(d) => json!({ "record": d }),
        Subject::Range(a, b) => json!({ "range": [a, b] }),
        Subject::Correlation(c) => json!({ "correlation": c }),
        Subject::Exchange(d) => json!({ "exchange": d }),
    }
}

fn derivation_text(derivation: &Derivation) -> &str {
    match derivation {
        Derivation::Token(t) | Derivation::Digest(t) => t,
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

impl Envelope {
    /// The signed members that are present, as a JSON-model map.
    pub fn signed_members(&self) -> Map<String, Value> {
        let mut out = Map::new();
        out.insert("profile".into(), json!(self.profile));
        out.insert("request_digest".into(), json!(self.request_digest));
        out.insert("subject".into(), subject_value(&self.subject));
        out.insert("anchor".into(), self.anchor.to_value());
        out.insert("artifact_digest".into(), json!(self.artifact_digest));
        out.insert("responder".into(), json!(self.responder));
        out.insert("issued_at".into(), json!(self.issued_at));
        if let Some(d) = &self.derivation {
            out.insert("derivation".into(), json!(derivation_text(d)));
        }
        if !self.verification.is_empty() {
            let entries: Vec<Value> = self
                .verification
                .iter()
                .map(|e| json!({"kind": e.kind, "digest": e.digest}))
                .collect();
            out.insert("verification".into(), Value::Array(entries));
        }
        out
    }

    /// The bytes the signature covers: UTF-8 of RFC 8785 over
    /// [`Envelope::signed_members`], whatever the reply's binding.
    pub fn signing_body(&self) -> Vec<u8> {
        crate::jcs::to_string(&Value::Object(self.signed_members()))
            .expect("the signed members hold only text, maps, arrays and integers")
            .into_bytes()
    }

    /// The reply octets in `binding`.
    pub fn encode(&self, binding: Binding) -> Vec<u8> {
        write_reply(Item::Map(self.reply_members()), binding)
    }

    /// [`Envelope::encode`] with `receipts` as the unsigned top-level
    /// [`WITNESS_RECEIPTS`] member; with none, the member is left out and the
    /// octets are those of [`Envelope::encode`]. What is signed is the same
    /// either way. A receipt holding a number other than an integer from 0 to
    /// 2^53 - 1, or nesting the reply deeper than 128 levels, is refused.
    pub fn encode_with_witness_receipts(
        &self,
        binding: Binding,
        receipts: &[Value],
    ) -> Result<Vec<u8>, ReplyError> {
        let mut members = self.reply_members();
        if !receipts.is_empty() {
            // Inside the reply map and the array: two levels.
            let items = receipts
                .iter()
                .map(|r| Item::try_from_json(r, 2))
                .collect::<Option<_>>()
                .ok_or(ReplyError::Member(WITNESS_RECEIPTS))?;
            members.push((WITNESS_RECEIPTS.into(), Item::Array(items)));
        }
        Ok(write_reply(Item::Map(members), binding))
    }

    fn reply_members(&self) -> Vec<(String, Item)> {
        let mut members: Vec<(String, Item)> = self
            .signed_members()
            .into_iter()
            .map(|(k, v)| (k, Item::from_json(&v)))
            .collect();
        members.push(("sig".into(), Item::Text(self.sig.clone())));
        members.push(("artifact".into(), Item::Bytes(self.artifact.clone())));
        if !self.verification_content.is_empty() {
            let items = self
                .verification_content
                .iter()
                .map(|o| Item::Bytes(o.clone()))
                .collect();
            members.push(("verification_content".into(), Item::Array(items)));
        }
        members
    }

    /// Check the envelope under its own `responder` key: the signature
    /// (strict Ed25519: no small-order keys, canonical signatures only), that
    /// the artifact hashes to `artifact_digest`, and that each verification
    /// item hashes to the digest at its position. It does not decide whether
    /// the key is the one you expected or whether the envelope answers your
    /// request: [`Envelope::verify_for`] does.
    pub fn verify(&self) -> Result<(), EnvelopeError> {
        let key = parse_key(&self.responder).ok_or(EnvelopeError::Key)?;
        let sig = parse_sig(&self.sig).ok_or(EnvelopeError::SignatureForm)?;
        key.verify_strict(&self.signing_body(), &sig)
            .map_err(|_| EnvelopeError::Signature)?;
        if sha256_hex(&self.artifact) != self.artifact_digest {
            return Err(EnvelopeError::ArtifactDigest);
        }
        if self.verification.len() != self.verification_content.len() {
            return Err(EnvelopeError::VerificationCount);
        }
        for (i, (entry, octets)) in self
            .verification
            .iter()
            .zip(&self.verification_content)
            .enumerate()
        {
            if sha256_hex(octets) != entry.digest {
                return Err(EnvelopeError::VerificationDigest(i));
            }
        }
        Ok(())
    }

    /// Accept the envelope as the answer of the responder whose key is
    /// `responder_key` to the request whose octets as sent are
    /// `request_bytes`, a request that named [`PROFILE`] or no profile:
    /// [`Envelope::verify_for_profile`] with [`PROFILE`].
    pub fn verify_for(
        &self,
        responder_key: &VerifyingKey,
        request_bytes: &[u8],
    ) -> Result<(), EnvelopeError> {
        self.verify_for_profile(PROFILE, responder_key, request_bytes)
    }

    /// Accept the envelope as the answer to a request that asked for
    /// `profile`: the envelope must name exactly that identifier (profile
    /// §3.3 step 5), one of [`PROFILES`], the key and the request digest must
    /// be those, and [`Envelope::verify`] must pass. Whether the artifact is
    /// the answer you wanted (its subject, its anchor, its material) is for
    /// you to judge from the verified members.
    pub fn verify_for_profile(
        &self,
        profile: &str,
        responder_key: &VerifyingKey,
        request_bytes: &[u8],
    ) -> Result<(), EnvelopeError> {
        if !PROFILES.contains(&profile) || self.profile != profile {
            return Err(EnvelopeError::Profile);
        }
        if self.responder != hex::encode(responder_key.to_bytes()) {
            return Err(EnvelopeError::WrongKey);
        }
        if self.request_digest != request_digest(request_bytes) {
            return Err(EnvelopeError::WrongRequest);
        }
        self.verify()
    }
}

/// Why an envelope does not verify, or cannot be accepted.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum EnvelopeError {
    #[error("responder is not an Ed25519 public key in 64 lowercase hex")]
    Key,
    #[error("sig is not 128 lowercase hex characters")]
    SignatureForm,
    #[error("the signature does not verify under the responder key")]
    Signature,
    #[error("the artifact does not hash to its signed digest")]
    ArtifactDigest,
    #[error("the number of verification entries and items differ")]
    VerificationCount,
    #[error("verification item {0} does not hash to its signed digest")]
    VerificationDigest(usize),
    #[error("the envelope does not name the profile requested, or that profile is not evidence-interop/0, /1 or /2")]
    Profile,
    #[error("the envelope is signed by another key than the responder's")]
    WrongKey,
    #[error("the envelope answers another request")]
    WrongRequest,
}

fn parse_key(hex_key: &str) -> Option<VerifyingKey> {
    let bytes: [u8; 32] = lower_hex(hex_key)?.try_into().ok()?;
    VerifyingKey::from_bytes(&bytes).ok()
}

fn parse_sig(hex_sig: &str) -> Option<Signature> {
    let bytes: [u8; 64] = lower_hex(hex_sig)?.try_into().ok()?;
    Some(Signature::from_bytes(&bytes))
}

fn lower_hex(s: &str) -> Option<Vec<u8>> {
    if s.bytes().any(|c| c.is_ascii_uppercase()) {
        return None;
    }
    hex::decode(s).ok()
}

/// A reply's binding: the request's own encoding (profile §11.4.1 rule 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Binding {
    Json,
    Cbor,
}

/// Produces raw Ed25519 signatures over the exact bytes given, never a
/// pre-hash, so any key custodian can sign an envelope: an in-process
/// [`SigningKey`], an HSM, a host's own principal.
pub trait Signer {
    /// The public key, 64 lowercase hex.
    fn key_id(&self) -> String;
    /// The signature over `message`.
    fn sign(&self, message: &[u8]) -> Result<[u8; 64], String>;
}

impl Signer for SigningKey {
    fn key_id(&self) -> String {
        hex::encode(self.verifying_key().to_bytes())
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; 64], String> {
        Ok(ed25519_dalek::Signer::sign(self, message).to_bytes())
    }
}

/// What an envelope is built from: everything but the request digest, the
/// responder key and the signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvelopeParts {
    /// The request's subject, by value.
    pub subject: Subject,
    /// The request's derivation, when it had one.
    pub derivation: Option<Derivation>,
    pub anchor: Anchor,
    /// The canonical artifact's octets, the same for every requester
    /// (-00 §5).
    pub artifact: Vec<u8>,
    /// `(kind, octets)` per item of verification material, in order.
    pub verification: Vec<(String, Vec<u8>)>,
    pub issued_at: String,
}

/// Why an envelope is not signed.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SignError {
    #[error("not an envelope a request could ask for: {0}")]
    Subject(&'static str),
    #[error("anchor digest must be 64 lowercase hex")]
    AnchorDigest,
    #[error("artifact must not be empty (profile §6.2)")]
    EmptyArtifact,
    #[error("issued_at must be YYYY-MM-DDTHH:MM:SSZ (profile §5.2)")]
    IssuedAt,
    #[error("freshness must be a size (0 to 2^53 - 1) or a YYYY-MM-DDTHH:MM:SSZ time")]
    Freshness,
    #[error("a verification kind must be non-empty text")]
    Kind,
    #[error("the signer signed under a key other than its key_id")]
    SignerKey,
    #[error("the profile is not evidence-interop/0, /1 or /2")]
    Profile,
    #[error("the signer failed: {0}")]
    Signer(String),
}

/// Build and sign the profile envelope for an artifact served in answer to
/// the request whose octets as received are `request_bytes`. Refuses,
/// before anything is signed, an envelope the profile does not allow: a
/// subject or derivation a request could not carry, an anchor that is not a
/// digest, an empty artifact, an `issued_at` or time freshness outside the
/// §5.2 form, or a size freshness outside the profile's integers. The
/// envelope names [`PROFILE`]; [`sign_with_profile`] signs under another.
pub fn sign(
    request_bytes: &[u8],
    parts: EnvelopeParts,
    signer: &dyn Signer,
) -> Result<Envelope, SignError> {
    sign_with_profile(PROFILE, request_bytes, parts, signer)
}

/// [`sign`] under `profile`, one of [`PROFILES`]: sign under the identifier
/// the request asked for (profile §3.3).
pub fn sign_with_profile(
    profile: &str,
    request_bytes: &[u8],
    parts: EnvelopeParts,
    signer: &dyn Signer,
) -> Result<Envelope, SignError> {
    if !PROFILES.contains(&profile) {
        return Err(SignError::Profile);
    }
    check_subject(&parts.subject).map_err(SignError::Subject)?;
    if let Some(d) = &parts.derivation {
        check_derivation(d).map_err(SignError::Subject)?;
    }
    if !is_digest(&parts.anchor.digest) {
        return Err(SignError::AnchorDigest);
    }
    if parts.artifact.is_empty() {
        return Err(SignError::EmptyArtifact);
    }
    if !is_profile_time(&parts.issued_at) {
        return Err(SignError::IssuedAt);
    }
    match &parts.anchor.freshness {
        Some(AnchorFreshness::Size(n)) if *n > MAX_INTEGER => return Err(SignError::Freshness),
        Some(AnchorFreshness::Time(t)) if !is_profile_time(t) => return Err(SignError::Freshness),
        _ => {}
    }
    if parts.verification.iter().any(|(kind, _)| kind.is_empty()) {
        return Err(SignError::Kind);
    }
    let mut envelope = Envelope {
        profile: profile.to_string(),
        request_digest: request_digest(request_bytes),
        subject: parts.subject,
        derivation: parts.derivation,
        anchor: parts.anchor,
        artifact_digest: sha256_hex(&parts.artifact),
        verification: parts
            .verification
            .iter()
            .map(|(kind, octets)| VerificationEntry {
                kind: kind.clone(),
                digest: sha256_hex(octets),
            })
            .collect(),
        responder: signer.key_id(),
        issued_at: parts.issued_at,
        sig: String::new(),
        artifact: parts.artifact,
        verification_content: parts.verification.into_iter().map(|(_, o)| o).collect(),
    };
    let sig = signer
        .sign(&envelope.signing_body())
        .map_err(SignError::Signer)?;
    let key = parse_key(&envelope.responder).ok_or(SignError::SignerKey)?;
    if key
        .verify_strict(&envelope.signing_body(), &Signature::from_bytes(&sig))
        .is_err()
    {
        return Err(SignError::SignerKey);
    }
    envelope.sig = hex::encode(sig);
    Ok(envelope)
}

/// The profile's time form (§5.2): `YYYY-MM-DDTHH:MM:SSZ`, naming a real
/// instant, with no fraction.
pub fn is_profile_time(s: &str) -> bool {
    s.len() == 20 && parse_utc(s).is_some()
}

fn check_subject(subject: &Subject) -> Result<(), &'static str> {
    match subject {
        Subject::FullHistory | Subject::Checkpoints => Ok(()),
        Subject::Record(d) | Subject::Exchange(d) if is_digest(d) => Ok(()),
        Subject::Record(_) | Subject::Exchange(_) => Err("subject digest is not 64 lowercase hex"),
        Subject::Range(a, b) if a > b => Err("range start is after its end"),
        Subject::Range(_, b) if *b > MAX_INTEGER => Err("range is not two profile integers"),
        Subject::Range(..) => Ok(()),
        Subject::CheckpointRange(a, b) if a > b => Err("checkpoint_range start is after its end"),
        Subject::CheckpointRange(_, b) if *b > MAX_INTEGER => {
            Err("checkpoint_range is not two profile integers")
        }
        Subject::CheckpointRange(..) => Ok(()),
        Subject::Correlation(c) if c.is_empty() => Err("correlation is not non-empty text"),
        Subject::Correlation(_) => Ok(()),
    }
}

fn check_derivation(derivation: &Derivation) -> Result<(), &'static str> {
    match crate::request::derivation_from_text(derivation_text(derivation)) {
        Ok(read) if read == *derivation => Ok(()),
        _ => Err("derivation is neither a registered token form nor a digest"),
    }
}

/// A reply as carried: exactly one of an envelope or a refusal (profile §1,
/// "Message type").
#[derive(Clone, Debug, PartialEq)]
pub enum Reply {
    Envelope(Box<Envelope>),
    /// The refusal object in the JSON data model, for
    /// [`crate::refusal::verify_for`].
    Refusal(Value),
}

/// Why reply octets are not a reply this crate can authenticate.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ReplyError {
    #[error("the reply is not well formed in its binding: {0}")]
    Encoding(&'static str),
    #[error("the reply is not a map")]
    NotAMap,
    #[error("the reply carries both artifact_digest and reason")]
    Both,
    #[error("the reply is neither an envelope nor a refusal (a transport condition)")]
    Neither,
    #[error("the envelope member {0} is missing or has the wrong type")]
    Member(&'static str),
}

/// Read reply octets as carried in `binding`: a map carrying
/// `artifact_digest` is an envelope, one carrying `reason` a refusal. In the
/// CBOR binding the reply must be in core deterministic encoding; in the
/// JSON binding byte strings are unpadded base64url and a duplicate member
/// name makes the reply unreadable.
pub fn parse_reply(octets: &[u8], binding: Binding) -> Result<Reply, ReplyError> {
    let members = read_members(octets, binding)?;
    let get = |name: &str| members.iter().find(|(k, _)| k == name).map(|(_, v)| v);
    match (get("artifact_digest").is_some(), get("reason").is_some()) {
        (true, true) => Err(ReplyError::Both),
        (false, false) => Err(ReplyError::Neither),
        (false, true) => read_refusal(members),
        (true, false) => read_envelope(&members, binding).map(|e| Reply::Envelope(Box::new(e))),
    }
}

/// The [`WITNESS_RECEIPTS`] a reply carries, in the JSON data model, empty
/// when it carries none. Nothing signs them and this checks none of them:
/// read the reply itself with [`parse_reply`], and check each Receipt under a
/// witness key you trust. A member that is not an array, or that holds a
/// byte string, is an error here; [`parse_reply`] does not read it.
pub fn witness_receipts(octets: &[u8], binding: Binding) -> Result<Vec<Value>, ReplyError> {
    let members = read_members(octets, binding)?;
    let error = ReplyError::Member(WITNESS_RECEIPTS);
    match members.iter().find(|(k, _)| k == WITNESS_RECEIPTS) {
        None => Ok(Vec::new()),
        Some((_, Item::Array(items))) => items
            .iter()
            .map(Item::to_plain_json)
            .collect::<Option<_>>()
            .ok_or(error),
        Some(_) => Err(error),
    }
}

/// The reply map's members, read strictly in `binding`.
fn read_members(octets: &[u8], binding: Binding) -> Result<Vec<(String, Item)>, ReplyError> {
    let root = match binding {
        Binding::Json => Item::from_json_octets(octets)?,
        Binding::Cbor => {
            crate::det_cbor::check_reply(octets).map_err(ReplyError::Encoding)?;
            let value = crate::det_cbor::decode_value(&mut &octets[..])
                .ok_or(ReplyError::Encoding("not well-formed CBOR"))?;
            Item::from_cbor(&value).ok_or(ReplyError::Encoding("not the profile's data model"))?
        }
    };
    let Item::Map(members) = root else {
        return Err(ReplyError::NotAMap);
    };
    Ok(members)
}

/// `root` as reply octets in `binding`.
fn write_reply(root: Item, binding: Binding) -> Vec<u8> {
    match binding {
        Binding::Json => crate::jcs::to_string(&root.to_json())
            .expect("the reply holds only text, maps, arrays and integers")
            .into_bytes(),
        Binding::Cbor => {
            let mut out = Vec::new();
            ciborium::into_writer(&root.to_cbor(), &mut out).expect("writing to a Vec never fails");
            out
        }
    }
}

/// The members a refusal's verification reads (-00 §4.2; A7), and
/// `policy_digest`, which it reads under `evidence-interop/2` (v2 §6.3).
/// They are text, so a byte string there is refused, never read as its
/// base64url text; other members are ignored by verification and pass
/// through.
const REFUSAL_MEMBERS: [&str; 7] = [
    "request_digest",
    "reason",
    "issued_at",
    "key_id",
    "sig",
    "detail",
    "policy_digest",
];

fn read_refusal(members: Vec<(String, Item)>) -> Result<Reply, ReplyError> {
    let mut out = Map::new();
    for (k, v) in members {
        let value = if REFUSAL_MEMBERS.contains(&k.as_str()) {
            v.to_plain_json()
                .ok_or(ReplyError::Encoding("a refusal member is a byte string"))?
        } else {
            v.to_json()
        };
        out.insert(k, value);
    }
    Ok(Reply::Refusal(Value::Object(out)))
}

fn read_envelope(members: &[(String, Item)], binding: Binding) -> Result<Envelope, ReplyError> {
    let get = |name: &str| members.iter().find(|(k, _)| k == name).map(|(_, v)| v);
    let text = |name: &'static str| match get(name) {
        Some(Item::Text(s)) => Ok(s.clone()),
        _ => Err(ReplyError::Member(name)),
    };
    let bytes = |item: &Item| -> Option<Vec<u8>> {
        match (binding, item) {
            (Binding::Cbor, Item::Bytes(b)) => Some(b.clone()),
            (Binding::Json, Item::Text(s)) => decode_base64url(s),
            _ => None,
        }
    };
    // Signed members are text, maps, arrays and integers only (profile §5.1):
    // a byte string there is refused, never read as its base64url text.
    let subject_json = get("subject")
        .and_then(Item::to_plain_json)
        .ok_or(ReplyError::Member("subject"))?;
    let subject = crate::request::subject_from_value(&subject_json)
        .map_err(|_| ReplyError::Member("subject"))?;
    let derivation = match get("derivation") {
        None => None,
        Some(Item::Text(s)) => Some(
            crate::request::derivation_from_text(s)
                .map_err(|_| ReplyError::Member("derivation"))?,
        ),
        Some(_) => return Err(ReplyError::Member("derivation")),
    };
    let anchor = match get("anchor") {
        Some(Item::Map(a)) => {
            let mut digest = None;
            let mut freshness = None;
            for (k, v) in a {
                match (k.as_str(), v) {
                    ("digest", Item::Text(s)) => digest = Some(s.clone()),
                    ("freshness", Item::UInt(n)) => freshness = Some(AnchorFreshness::Size(*n)),
                    ("freshness", Item::Text(t)) => {
                        freshness = Some(AnchorFreshness::Time(t.clone()))
                    }
                    _ => return Err(ReplyError::Member("anchor")),
                }
            }
            Anchor {
                digest: digest.ok_or(ReplyError::Member("anchor"))?,
                freshness,
            }
        }
        _ => return Err(ReplyError::Member("anchor")),
    };
    let verification = match get("verification") {
        None => Vec::new(),
        // Present means there is material (profile §6.2): an empty array is
        // not a conforming member, and would sign differently from absence.
        Some(Item::Array(entries)) if entries.is_empty() => {
            return Err(ReplyError::Member("verification"))
        }
        Some(Item::Array(entries)) => entries
            .iter()
            .map(|entry| match entry {
                Item::Map(m) if m.len() == 2 => {
                    let field = |n: &str| {
                        m.iter().find(|(k, _)| k == n).and_then(|(_, v)| match v {
                            Item::Text(s) => Some(s.clone()),
                            _ => None,
                        })
                    };
                    Some(VerificationEntry {
                        kind: field("kind")?,
                        digest: field("digest")?,
                    })
                }
                _ => None,
            })
            .collect::<Option<Vec<_>>>()
            .ok_or(ReplyError::Member("verification"))?,
        Some(_) => return Err(ReplyError::Member("verification")),
    };
    let artifact = get("artifact")
        .and_then(bytes)
        .ok_or(ReplyError::Member("artifact"))?;
    let verification_content = match get("verification_content") {
        None => Vec::new(),
        Some(Item::Array(items)) => items
            .iter()
            .map(bytes)
            .collect::<Option<Vec<_>>>()
            .ok_or(ReplyError::Member("verification_content"))?,
        Some(_) => return Err(ReplyError::Member("verification_content")),
    };
    Ok(Envelope {
        profile: text("profile")?,
        request_digest: text("request_digest")?,
        subject,
        derivation,
        anchor,
        artifact_digest: text("artifact_digest")?,
        verification,
        responder: text("responder")?,
        issued_at: text("issued_at")?,
        sig: text("sig")?,
        artifact,
        verification_content,
    })
}

fn decode_base64url(s: &str) -> Option<Vec<u8>> {
    let decoded = URL_SAFE_NO_PAD.decode(s).ok()?;
    // Only the one canonical form: re-encoding must give the same text.
    (URL_SAFE_NO_PAD.encode(&decoded) == s).then_some(decoded)
}

/// The profile's data model (§4): the JSON model plus byte strings, with
/// maps in member order as read. Integers are unsigned and at most 2^53 - 1.
#[derive(Clone, Debug, PartialEq)]
enum Item {
    Null,
    Bool(bool),
    UInt(u64),
    Text(String),
    Bytes(Vec<u8>),
    Array(Vec<Item>),
    Map(Vec<(String, Item)>),
}

impl Item {
    fn from_json(v: &Value) -> Item {
        match v {
            Value::Null => Item::Null,
            Value::Bool(b) => Item::Bool(*b),
            Value::Number(n) => {
                Item::UInt(n.as_u64().expect("the envelope's integers are unsigned"))
            }
            Value::String(s) => Item::Text(s.clone()),
            Value::Array(a) => Item::Array(a.iter().map(Item::from_json).collect()),
            Value::Object(o) => Item::Map(
                o.iter()
                    .map(|(k, v)| (k.clone(), Item::from_json(v)))
                    .collect(),
            ),
        }
    }

    /// A value a caller supplies, `depth` containers down: `None` for a
    /// number outside the profile's integers, or a container past the
    /// nesting limit.
    fn try_from_json(v: &Value, depth: usize) -> Option<Item> {
        if matches!(v, Value::Array(_) | Value::Object(_)) && depth >= crate::det_cbor::MAX_NESTING
        {
            return None;
        }
        Some(match v {
            Value::Number(n) => Item::UInt(n.as_u64().filter(|n| *n <= MAX_INTEGER)?),
            Value::Array(a) => Item::Array(
                a.iter()
                    .map(|v| Item::try_from_json(v, depth + 1))
                    .collect::<Option<_>>()?,
            ),
            Value::Object(o) => Item::Map(
                o.iter()
                    .map(|(k, v)| Some((k.clone(), Item::try_from_json(v, depth + 1)?)))
                    .collect::<Option<_>>()?,
            ),
            scalar => Item::from_json(scalar),
        })
    }

    /// Read JSON octets, refusing a duplicate member name at any depth, any
    /// number that is not a profile integer, and nesting deeper than 128
    /// levels, the limit every implementation shares (`vectors/json-nesting/`).
    fn from_json_octets(octets: &[u8]) -> Result<Item, ReplyError> {
        crate::strict_json::decode(octets)
            .map(|value| Item::from_json(&value))
            .ok_or(ReplyError::Encoding("not JSON in the profile's data model"))
    }

    /// From a decoded CBOR item already checked deterministic: `None` for
    /// anything outside the data model.
    fn from_cbor(v: &ciborium::Value) -> Option<Item> {
        use ciborium::Value as C;
        Some(match v {
            C::Null => Item::Null,
            C::Bool(b) => Item::Bool(*b),
            C::Integer(i) => Item::UInt(u64::try_from(*i).ok()?),
            C::Text(s) => Item::Text(s.clone()),
            C::Bytes(b) => Item::Bytes(b.clone()),
            C::Array(a) => Item::Array(a.iter().map(Item::from_cbor).collect::<Option<_>>()?),
            C::Map(entries) => Item::Map(
                entries
                    .iter()
                    .map(|(k, v)| match k {
                        C::Text(key) => Some((key.clone(), Item::from_cbor(v)?)),
                        _ => None,
                    })
                    .collect::<Option<_>>()?,
            ),
            _ => return None,
        })
    }

    /// The JSON data model, or `None` when a byte string is anywhere inside.
    fn to_plain_json(&self) -> Option<Value> {
        Some(match self {
            Item::Bytes(_) => return None,
            Item::Array(a) => {
                Value::Array(a.iter().map(Item::to_plain_json).collect::<Option<_>>()?)
            }
            Item::Map(m) => Value::Object(
                m.iter()
                    .map(|(k, v)| Some((k.clone(), v.to_plain_json()?)))
                    .collect::<Option<_>>()?,
            ),
            other => other.to_json(),
        })
    }

    /// The JSON binding's form: byte strings as unpadded base64url.
    fn to_json(&self) -> Value {
        match self {
            Item::Null => Value::Null,
            Item::Bool(b) => json!(b),
            Item::UInt(n) => json!(n),
            Item::Text(s) => json!(s),
            Item::Bytes(b) => json!(URL_SAFE_NO_PAD.encode(b)),
            Item::Array(a) => Value::Array(a.iter().map(Item::to_json).collect()),
            Item::Map(m) => {
                Value::Object(m.iter().map(|(k, v)| (k.clone(), v.to_json())).collect())
            }
        }
    }

    /// The CBOR binding's form, with every map's keys in the bytewise order
    /// of their encodings (RFC 8949 §4.2.1).
    fn to_cbor(&self) -> ciborium::Value {
        use ciborium::Value as C;
        match self {
            Item::Null => C::Null,
            Item::Bool(b) => C::Bool(*b),
            Item::UInt(n) => C::Integer((*n).into()),
            Item::Text(s) => C::Text(s.clone()),
            Item::Bytes(b) => C::Bytes(b.clone()),
            Item::Array(a) => C::Array(a.iter().map(Item::to_cbor).collect()),
            Item::Map(m) => {
                let mut entries: Vec<(Vec<u8>, C, C)> = m
                    .iter()
                    .map(|(k, v)| {
                        let key = C::Text(k.clone());
                        let mut encoded = Vec::new();
                        ciborium::into_writer(&key, &mut encoded)
                            .expect("writing to a Vec never fails");
                        (encoded, key, v.to_cbor())
                    })
                    .collect();
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                C::Map(entries.into_iter().map(|(_, k, v)| (k, v)).collect())
            }
        }
    }
}
