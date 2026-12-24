//! Verification of a person signature (`spec/person-signature-v0.md`, cited
//! as PS): a person's signature, made with the person's own key, over the
//! digest of a record that another party signed, carried beside that record
//! in `person_signatures`.
//!
//! [`verify_person_signatures`] runs PS §6.2 over each person signature that
//! names the target record and reports the record's PS §6.3 status. It only
//! verifies: enrolment (how a key comes to be a person's) is the using
//! profile's (PS §8.1), and nothing here is stored between calls.
//!
//! A [`Status::Pass`] proves that whoever could use the person key made an
//! assertion over the signed octets, at an allowed origin, for the relying
//! party id, with the user-present flag set. A caller MUST NOT present it as
//! establishing that the person rather than whoever controls the key made it,
//! that the person saw or read the record, consent in the person's own words
//! beyond what the record says, or when the person signed (PS §7).
//!
//! The crate's strict JSON decoder reads the client data and the carrier, so
//! an unpaired surrogate escape or nesting deeper than 128 levels is refused.
//! An Ed25519 person key of small order never passes: it verifies forged
//! signatures over any message.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use p256::ecdsa::signature::Verifier as _;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::fmt;

use crate::cosekey;
use crate::json;

const VERSION: &str = "person-signature/0";
const KEY_TYPE_WEBAUTHN: &str = "webauthn";
const ALG_ES256: i64 = -7;
const ALG_EDDSA: i64 = -8;

/// A P-256 SubjectPublicKeyInfo up to its 65-octet uncompressed point
/// (RFC 5480): the only DER encoding of one.
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
/// An Ed25519 SubjectPublicKeyInfo up to its 32-octet key (RFC 8410).
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// A public key in the form of PS §4.2 `key`, with `spki` as DER octets
/// rather than base64url.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    /// The COSE algorithm: -7 (ES256) or -8 (EdDSA). A key under any other
    /// is the same key as none.
    pub alg: i64,
    /// The DER SubjectPublicKeyInfo.
    pub spki: Vec<u8>,
}

/// A key that signed the record or its envelope (PS §6.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExcludedKey {
    Key(PublicKey),
    /// A raw Ed25519 key identifier; the same key as a -8 key with these
    /// octets.
    Ed25519([u8; 32]),
}

/// The inputs the using profile supplies (PS §6.1). None is ever taken from
/// the person signature.
///
/// One call has one relying party id and origin policy, which PS §6.1 ties to
/// the person key: every key in `person_keys` must have been enrolled with
/// exactly this relying party id, these origins and top origins, and this
/// user verification rule. A caller with keys enrolled differently calls once
/// per policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifierInputs {
    /// 64 lowercase hexadecimal characters.
    pub target_record_digest: String,
    pub person_keys: Vec<PublicKey>,
    pub excluded_keys: Vec<ExcludedKey>,
    pub relying_party_id: String,
    pub allowed_origins: Vec<String>,
    /// Empty when no cross-origin ceremony counts.
    pub allowed_top_origins: Vec<String>,
    pub user_verification_required: bool,
}

/// Why the inputs or the carrier cannot be verified against:
/// [`verify_person_signatures`] returns it, and no report, when the target
/// record digest is not in its form, a -7 or -8 person or excluded key's
/// `spki` is not of its algorithm, or the `person_signatures` text is not a
/// JSON array this crate's strict decoder reads. It says nothing about any
/// signature, and it does not make the signed record invalid (PS §6.3): the
/// record is only not shown to be signed by the person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputError {
    /// `target_record_digest` is not 64 lowercase hexadecimal characters.
    TargetRecordDigest,
    /// `person_keys[n]` is a -7 or -8 key whose `spki` is not of that
    /// algorithm in the form of PS §4.2.
    PersonKey(usize),
    /// `excluded_keys[n]`, the same way.
    ExcludedKey(usize),
    /// The `person_signatures` text is not a JSON array.
    PersonSignatures(String),
}

impl fmt::Display for InputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TargetRecordDigest => {
                f.write_str("target record digest is not 64 lowercase hexadecimal characters")
            }
            Self::PersonKey(n) => {
                write!(f, "person key {n} has an spki that does not match its alg")
            }
            Self::ExcludedKey(n) => {
                write!(
                    f,
                    "excluded key {n} has an spki that does not match its alg"
                )
            }
            Self::PersonSignatures(why) => write!(f, "person_signatures: {why}"),
        }
    }
}

impl std::error::Error for InputError {}

/// An IP §7.1 status. A single signature is never `NotPresent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Pass,
    Fail,
    NotChecked,
    NotPresent,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::NotChecked => "NOT_CHECKED",
            Self::NotPresent => "NOT_PRESENT",
        }
    }
}

/// Why a person signature is not `PASS` (PS §6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Malformed,
    UnsupportedKeyType,
    UnsupportedAlgorithm,
    NoPersonKey,
    NotAPersonKey,
    RecordSignerKey,
    WrongType,
    WrongChallenge,
    OriginNotAllowed,
    CrossOrigin,
    WrongRelyingParty,
    UserNotPresent,
    UserNotVerified,
    BadSignature,
}

impl Reason {
    /// The reason as PS §6.2 writes it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::UnsupportedKeyType => "unsupported key type",
            Self::UnsupportedAlgorithm => "unsupported algorithm",
            Self::NoPersonKey => "no person key",
            Self::NotAPersonKey => "not a person key",
            Self::RecordSignerKey => "record signer key",
            Self::WrongType => "wrong type",
            Self::WrongChallenge => "wrong challenge",
            Self::OriginNotAllowed => "origin not allowed",
            Self::CrossOrigin => "cross-origin",
            Self::WrongRelyingParty => "wrong relying party",
            Self::UserNotPresent => "user not present",
            Self::UserNotVerified => "user not verified",
            Self::BadSignature => "bad signature",
        }
    }
}

/// The authenticator's own statements (PS §8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flags {
    pub up: bool,
    pub uv: bool,
    pub be: bool,
    pub bs: bool,
}

/// What PS §7 reports for one person signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureResult {
    /// Its position in `person_signatures`.
    pub index: usize,
    pub status: Status,
    /// `None` for a `PASS`.
    pub reason: Option<Reason>,
    /// Its `key_type`, when that is a text string.
    pub key_type: Option<String>,
    /// Its `key.alg`, for a `webauthn` one that has an integer there; `None`
    /// also for one outside `i64`, which is no COSE algorithm of PS §4.2.
    pub alg: Option<i64>,
    /// Set, with `sign_count`, for a signature that reached step 7.
    pub flags: Option<Flags>,
    /// The signature counter as found; reported and never checked.
    pub sign_count: Option<u32>,
    /// Set for a `PASS`.
    pub method: Option<&'static str>,
    /// For a `PASS`, the person key that signed: the one of
    /// [`VerifierInputs::person_keys`] that is the same key.
    pub person_key: Option<PublicKey>,
}

/// The record's `person_signature` property (PS §6.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// Only [`Status::Pass`] means the record is signed by the person.
    pub status: Status,
    /// One entry per person signature that names the target record.
    pub signatures: Vec<SignatureResult>,
}

/// Verifies the person signatures of one record.
///
/// `person_signatures_json` is the JSON text of the carrier's
/// `person_signatures` array (PS §5), or `None` when it has no such member.
/// It is text, not a parsed value, because a parsed value has lost the
/// repeated member name that makes a person signature malformed (PS §3.1).
/// Elements that do not name the target record digest are ignored.
///
/// # Errors
///
/// [`InputError`] when the inputs are not in the PS §6.1 forms or the text is
/// not a JSON array.
pub fn verify_person_signatures(
    person_signatures_json: Option<&[u8]>,
    inputs: &VerifierInputs,
) -> Result<Report, InputError> {
    let target = inputs.target_record_digest.as_str();
    if !is_digest(target) {
        return Err(InputError::TargetRecordDigest);
    }
    let person_keys = inputs
        .person_keys
        .iter()
        .enumerate()
        .map(|(n, key)| match Point::of(key.alg, &key.spki) {
            Ok(point) => Ok((point, key)),
            Err(()) => Err(InputError::PersonKey(n)),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let excluded_keys = inputs
        .excluded_keys
        .iter()
        .enumerate()
        .map(|(n, key)| match key {
            ExcludedKey::Ed25519(raw) => Ok(Some(Point::Ed25519(*raw))),
            ExcludedKey::Key(key) => {
                Point::of(key.alg, &key.spki).map_err(|()| InputError::ExcludedKey(n))
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    let elements = match person_signatures_json {
        None => Vec::new(),
        Some(text) => json::decode_array_elements(text)
            .map_err(|e| InputError::PersonSignatures(e.to_string()))?,
    };

    let context = Context {
        inputs,
        person_keys,
        excluded_keys,
    };
    let signatures: Vec<SignatureResult> = elements
        .iter()
        .enumerate()
        .filter_map(|(index, (element, repeated))| {
            let object = element.as_object()?;
            (object.get("record_digest").and_then(Value::as_str) == Some(target))
                .then(|| context.check(index, object, *repeated))
        })
        .collect();
    let status = [Status::Pass, Status::Fail, Status::NotChecked]
        .into_iter()
        .find(|status| signatures.iter().any(|s| s.status == *status))
        .unwrap_or(Status::NotPresent);
    Ok(Report { status, signatures })
}

/// The public key value two keys are compared by (PS §4.2), never the `spki`
/// octets.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Point {
    P256([u8; 65]),
    Ed25519([u8; 32]),
}

impl Point {
    /// `Ok(None)` for an algorithm PS §4.2 does not define, whose key is the
    /// same key as no other; `Err` when `spki` does not match `alg`.
    fn of(alg: i64, spki: &[u8]) -> Result<Option<Self>, ()>
    where
        Self: Sized,
    {
        match alg {
            ALG_ES256 => {
                let point: [u8; 65] = spki
                    .strip_prefix(&P256_SPKI_PREFIX)
                    .and_then(|point| point.try_into().ok())
                    .ok_or(())?;
                if point[0] != 0x04 || p256::ecdsa::VerifyingKey::from_sec1_bytes(&point).is_err() {
                    return Err(());
                }
                Ok(Some(Self::P256(point)))
            }
            ALG_EDDSA => spki
                .strip_prefix(&ED25519_SPKI_PREFIX)
                .and_then(|key| key.try_into().ok())
                .map(|key| Some(Self::Ed25519(key)))
                .ok_or(()),
            _ => Ok(None),
        }
    }

    /// Whether `signature` verifies over `message`: DER ECDSA for P-256, the
    /// crate's Ed25519 rule (which refuses a key of small order) otherwise.
    fn verifies(&self, message: &[u8], signature: &[u8]) -> bool {
        match self {
            Self::P256(point) => {
                let (Ok(key), Ok(signature)) = (
                    p256::ecdsa::VerifyingKey::from_sec1_bytes(point),
                    p256::ecdsa::Signature::from_der(signature),
                ) else {
                    return false;
                };
                key.verify(message, &signature).is_ok()
            }
            Self::Ed25519(public) => {
                let key = cosekey::Key {
                    kty: cosekey::KTY_OKP,
                    alg: cosekey::ALG_EDDSA,
                    crv: cosekey::CRV_ED25519,
                    public: public.to_vec(),
                };
                cosekey::verify(&key, cosekey::ALG_EDDSA, message, signature)
            }
        }
    }
}

/// The key and proof of a well-formed `webauthn` person signature under -7 or
/// -8.
struct Assertion {
    key: Point,
    method: &'static str,
    authenticator_data: Vec<u8>,
    client_data_json: Vec<u8>,
    signature: Vec<u8>,
}

/// Steps 1 and 2: the well-formed assertion, or the status and reason that
/// stop the check there.
fn form(object: &Map<String, Value>) -> Result<Assertion, (Status, Reason)> {
    const MALFORMED: (Status, Reason) = (Status::Fail, Reason::Malformed);
    let [version, _digest, key_type, key, proof] = members(
        object,
        [
            "person_signature_version",
            "record_digest",
            "key_type",
            "key",
            "proof",
        ],
    )
    .ok_or(MALFORMED)?;
    if version.as_str() != Some(VERSION) {
        return Err(MALFORMED);
    }
    if key_type.as_str().ok_or(MALFORMED)? != KEY_TYPE_WEBAUTHN {
        return Err((Status::NotChecked, Reason::UnsupportedKeyType));
    }
    let [alg, spki] = key
        .as_object()
        .and_then(|key| members(key, ["alg", "spki"]))
        .ok_or(MALFORMED)?;
    let alg = integer(alg).ok_or(MALFORMED)?;
    let spki = binary(spki).ok_or(MALFORMED)?;
    let [authenticator_data, client_data_json, signature] = proof
        .as_object()
        .and_then(|proof| {
            members(
                proof,
                ["authenticator_data", "client_data_json", "signature"],
            )
        })
        .ok_or(MALFORMED)?;
    let authenticator_data = binary(authenticator_data).ok_or(MALFORMED)?;
    let client_data_json = binary(client_data_json).ok_or(MALFORMED)?;
    let signature = binary(signature).ok_or(MALFORMED)?;
    let unsupported = (Status::NotChecked, Reason::UnsupportedAlgorithm);
    // An integer outside i64 is well formed and names no algorithm here.
    let alg = alg.ok_or(unsupported)?;
    let key = Point::of(alg, &spki)
        .map_err(|()| MALFORMED)?
        .ok_or(unsupported)?;
    let method = match key {
        Point::P256(_) => "webauthn ES256 over person-signature/0",
        Point::Ed25519(_) => "webauthn EdDSA over person-signature/0",
    };
    Ok(Assertion {
        key,
        method,
        authenticator_data,
        client_data_json,
        signature,
    })
}

struct Context<'a> {
    inputs: &'a VerifierInputs,
    person_keys: Vec<(Option<Point>, &'a PublicKey)>,
    excluded_keys: Vec<Option<Point>>,
}

impl Context<'_> {
    fn check(&self, index: usize, object: &Map<String, Value>, repeated: bool) -> SignatureResult {
        let mut result = SignatureResult {
            index,
            status: Status::Fail,
            reason: Some(Reason::Malformed),
            key_type: object
                .get("key_type")
                .and_then(Value::as_str)
                .map(str::to_owned),
            alg: None,
            flags: None,
            sign_count: None,
            method: None,
            person_key: None,
        };
        if result.key_type.as_deref() == Some(KEY_TYPE_WEBAUTHN) {
            result.alg = object
                .get("key")
                .and_then(|key| key.get("alg"))
                .and_then(integer)
                .flatten();
        }
        if repeated {
            return result;
        }
        match self.steps(object, &mut result) {
            Ok(person_key) => {
                result.status = Status::Pass;
                result.reason = None;
                result.person_key = Some(person_key.clone());
            }
            Err((status, reason)) => {
                result.status = status;
                result.reason = Some(reason);
                result.method = None;
            }
        }
        result
    }

    /// PS §6.2, the seven steps in order.
    fn steps(
        &self,
        object: &Map<String, Value>,
        result: &mut SignatureResult,
    ) -> Result<&PublicKey, (Status, Reason)> {
        let fail = |reason| Err((Status::Fail, reason));
        // 1 and 2.
        let assertion = form(object)?;
        // 3.
        if self.person_keys.is_empty() {
            return Err((Status::NotChecked, Reason::NoPersonKey));
        }
        let Some(&(_, person_key)) = self
            .person_keys
            .iter()
            .find(|(point, _)| *point == Some(assertion.key))
        else {
            return fail(Reason::NotAPersonKey);
        };
        // 4.
        if self.excluded_keys.contains(&Some(assertion.key)) {
            return fail(Reason::RecordSignerKey);
        }
        // 5. The signed text is read from the record digest the signature
        // names, which selection made equal to the target.
        self.client_data(&assertion.client_data_json)?;
        // 6.
        let data = &assertion.authenticator_data;
        if !authenticator_data_form(data) {
            return fail(Reason::Malformed);
        }
        let flags = data[32];
        if data[..32] != Sha256::digest(self.inputs.relying_party_id.as_bytes())[..] {
            return fail(Reason::WrongRelyingParty);
        }
        if flags & 0x01 == 0 {
            return fail(Reason::UserNotPresent);
        }
        if self.inputs.user_verification_required && flags & 0x04 == 0 {
            return fail(Reason::UserNotVerified);
        }
        result.flags = Some(Flags {
            up: flags & 0x01 != 0,
            uv: flags & 0x04 != 0,
            be: flags & 0x08 != 0,
            bs: flags & 0x10 != 0,
        });
        result.sign_count = Some(u32::from_be_bytes([data[33], data[34], data[35], data[36]]));
        // 7.
        let mut message = data.clone();
        message.extend_from_slice(&Sha256::digest(&assertion.client_data_json));
        if !assertion.key.verifies(&message, &assertion.signature) {
            return fail(Reason::BadSignature);
        }
        result.method = Some(assertion.method);
        Ok(person_key)
    }

    /// PS §6.2 step 5.
    fn client_data(&self, octets: &[u8]) -> Result<(), (Status, Reason)> {
        let fail = |reason| Err((Status::Fail, reason));
        let text = octets.strip_prefix(b"\xef\xbb\xbf").unwrap_or(octets);
        let Ok(Value::Object(data)) = json::decode_no_duplicates(text) else {
            return fail(Reason::Malformed);
        };
        if data.get("type").and_then(Value::as_str) != Some("webauthn.get") {
            return fail(Reason::WrongType);
        }
        let signed = format!("{VERSION}:{}", self.inputs.target_record_digest);
        if data.get("challenge").and_then(binary).as_deref() != Some(signed.as_bytes()) {
            return fail(Reason::WrongChallenge);
        }
        let listed = |name: &str, allowed: &[String]| {
            data.get(name)
                .and_then(Value::as_str)
                .is_some_and(|origin| allowed.iter().any(|a| a == origin))
        };
        if !listed("origin", &self.inputs.allowed_origins) {
            return fail(Reason::OriginNotAllowed);
        }
        // PS §6.2: cross-origin when crossOrigin is true or topOrigin is there.
        let cross_origin = data.get("crossOrigin") == Some(&Value::Bool(true));
        if (cross_origin || data.contains_key("topOrigin"))
            && !listed("topOrigin", &self.inputs.allowed_top_origins)
        {
            return fail(Reason::CrossOrigin);
        }
        Ok(())
    }
}

/// The values of `object`'s members in `names` order, when it has exactly
/// those members.
fn members<'a, const N: usize>(
    object: &'a Map<String, Value>,
    names: [&str; N],
) -> Option<[&'a Value; N]> {
    if object.len() != N {
        return None;
    }
    let values: Vec<&Value> = names.iter().filter_map(|name| object.get(*name)).collect();
    values.try_into().ok()
}

/// `None` unless `value` is an integer (a number with no fraction or
/// exponent); `Some(None)` for one outside `i64`.
fn integer(value: &Value) -> Option<Option<i64>> {
    let Value::Number(number) = value else {
        return None;
    };
    let text = number.to_string();
    let digits = text.strip_prefix('-').unwrap_or(&text);
    digits
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| text.parse().ok())
}

/// A binary value (PS §1): base64url without padding, with no other character
/// and no non-zero trailing bits, all of which the engine rejects.
fn binary(value: &Value) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(value.as_str()?).ok()
}

fn is_digest(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// PS §6.2 step 6, the form of an assertion's authenticator data (WebAuthn
/// §6.1).
fn authenticator_data_form(data: &[u8]) -> bool {
    let Some(&flags) = data.get(32) else {
        return false;
    };
    if data.len() < 37 || flags & 0x40 != 0 || (flags & 0x10 != 0 && flags & 0x08 == 0) {
        return false;
    }
    let extensions = &data[37..];
    if flags & 0x80 == 0 {
        return extensions.is_empty();
    }
    extensions.first().is_some_and(|b| b >> 5 == 5) && one_cbor_item(extensions)
}

/// Whether `data` is exactly one well-formed CBOR item (RFC 8949) in which
/// every item has a definite length. Nothing is interpreted or built, and it
/// counts the items still to read instead of recursing.
fn one_cbor_item(mut data: &[u8]) -> bool {
    let mut pending: u64 = 1;
    while pending > 0 {
        pending -= 1;
        let Some((&head, rest)) = data.split_first() else {
            return false;
        };
        data = rest;
        let (major, info) = (head >> 5, head & 0x1f);
        let argument = match info {
            0..=23 => u64::from(info),
            24..=27 => {
                let size = 1usize << (info - 24);
                if data.len() < size {
                    return false;
                }
                let (bytes, rest) = data.split_at(size);
                data = rest;
                bytes.iter().fold(0, |n, &b| n << 8 | u64::from(b))
            }
            _ => return false,
        };
        match major {
            // A simple value below 32 may not be written in two octets.
            7 if info == 24 && argument < 32 => return false,
            2 | 3 => {
                let Some(rest) = usize::try_from(argument).ok().and_then(|n| data.get(n..)) else {
                    return false;
                };
                data = rest;
            }
            // Each of these items takes at least one octet, so a count
            // beyond what is left is refused before it can overflow.
            4 | 5 => {
                let items = if major == 5 {
                    argument.checked_mul(2)
                } else {
                    Some(argument)
                };
                match items.and_then(|n| pending.checked_add(n)) {
                    Some(n) if n <= data.len() as u64 => pending = n,
                    _ => return false,
                }
            }
            6 => pending += 1,
            _ => {}
        }
    }
    data.is_empty()
}
