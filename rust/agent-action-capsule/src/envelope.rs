//! Producer Envelope verification: a COSE_Sign1 over the raw 32-byte Capsule
//! ID (the draft's Producer Envelope profile). Port of `go/envelope`.
//!
//! The profile is exact: tag 18, a protected header holding only `alg`
//! (EdDSA -8, ML-DSA-65 -49 or ML-DSA-87 -50), content type
//! `application/agent-action-capsule-id` and `kid` (the raw 32-byte Ed25519
//! public key for -8, the COSE Key Thumbprint of the ML-DSA key otherwise), an
//! empty unprotected map, the attached Capsule ID as payload, and a signature
//! of the length the alg fixes. The CBOR reader below
//! applies the profile's encoding rules: definite lengths, the shortest form
//! of every argument and float, unique map keys, no trailing bytes, and no tag
//! but the outer tag 18. It takes every item at its face value: an untagged
//! map or byte string where the profile names one, so a null, undefined or
//! tagged header or payload is malformed. It also bounds nesting and
//! container sizes, which a conforming envelope never approaches; the finding
//! code for input past those bounds is implementation-defined. Authorizing
//! the key for an operator or developer is a separate policy, outside this
//! module.
//!
//! [`verify_record_signature`] grades a record's own producer signature (its
//! local-only `signature` and `key_id` members) as authored, unclaimed or
//! invalid, as the strict Evidence Bundle verifier reads it.

use crate::canonical::{is_local_only_field, json_digest};
use crate::cosekey;
use crate::verify::is_hex64;
use serde_json::{Map, Value};

/// Media type of the envelope's raw 32-byte payload.
pub const CONTENT_TYPE: &str = "application/agent-action-capsule-id";
/// COSE algorithm code point for EdDSA.
pub const COSE_ALGORITHM_EDDSA: i64 = -8;
// An ML-DSA-87 envelope is 4746 bytes, 4762 with a SHA-384 kid
// (vectors/pq-mldsa/envelope).
const MAX_ENVELOPE_BYTES: usize = 8192;
// Decoder bounds, matching go/envelope's CBOR decode options.
const MAX_NESTED_LEVELS: usize = 8;
// Go's cosekey decoder: `MaxNestedLevels: 4` counts arrays and maps.
const LENIENT_MAX_CONTAINERS: usize = 4;
const MAX_ARRAY_ELEMENTS: u64 = 16;
const MAX_MAP_PAIRS: u64 = 16;

/// One producer-envelope verification failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub code: String,
    pub detail: String,
}

/// The never-panicking result of [`verify`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerificationResult {
    pub ok: bool,
    pub findings: Vec<Finding>,
    pub capsule_id: String,
    /// The envelope's verified COSE algorithm; zero unless `ok`.
    pub alg: i64,
    /// The authenticated key; empty unless `ok`: the raw Ed25519 key for -8,
    /// the AKP `pub` of the selected candidate for -49 and -50.
    pub public_key: Vec<u8>,
}

/// Authenticates one producer envelope against a carried lowercase-hex Capsule
/// ID: an EdDSA envelope under the raw Ed25519 public key in its protected
/// `kid` header. An ML-DSA envelope names its key by thumbprint and needs
/// candidate keys: this reports it `envelope_key_unresolved`; use
/// [`verify_with_keys`].
pub fn verify(capsule_id: &str, data: &[u8]) -> VerificationResult {
    verify_with_keys(capsule_id, data, &[])
}

/// [`verify`] for every algorithm of the Producer Envelope profile
/// (draft-mih-scitt-agent-action-capsule-07, Signature algorithms): EdDSA
/// (-8) under the raw key in `kid`, and ML-DSA-65 (-49) and ML-DSA-87 (-50)
/// under the candidate whose COSE Key Thumbprint equals `kid`: SHA-256 for a
/// 32-byte `kid`, SHA-384 (the CNSA 2.0 profile, -50 only) for a 48-byte one.
/// The caller supplies the candidates out of band.
pub fn verify_with_keys(
    capsule_id: &str,
    data: &[u8],
    candidates: &[cosekey::Key],
) -> VerificationResult {
    let result = VerificationResult {
        capsule_id: capsule_id.to_string(),
        ..Default::default()
    };
    let fail = |code: &str, detail: String| VerificationResult {
        findings: vec![Finding {
            code: code.to_string(),
            detail,
        }],
        ..result.clone()
    };
    let wrong_content_type = || {
        fail(
            "envelope_content_type_mismatch",
            format!("protected content type (label 3) MUST be {CONTENT_TYPE:?}"),
        )
    };
    if !is_hex64(capsule_id) {
        if is_sha384_envelope(data) {
            return wrong_content_type();
        }
        return fail(
            "capsule_id_malformed",
            "capsule_id MUST be 64 lowercase hexadecimal characters".into(),
        );
    }
    let expected_payload = match hex::decode(capsule_id) {
        Ok(bytes) => bytes,
        Err(e) => return fail("capsule_id_malformed", e.to_string()),
    };
    if data.len() > MAX_ENVELOPE_BYTES {
        return fail(
            "envelope_too_large",
            format!(
                "producer envelope is {} bytes; maximum is {MAX_ENVELOPE_BYTES}",
                data.len()
            ),
        );
    }
    let envelope = match decode_envelope(data) {
        Ok(envelope) => envelope,
        Err(detail) => return fail("envelope_malformed", detail),
    };
    let header = |label: i64| {
        envelope
            .protected
            .iter()
            .find(|(key, _)| *key == i128::from(label))
            .map(|(_, value)| value)
    };

    let Some(alg) = envelope_algorithm(header(1)) else {
        return fail(
            "envelope_algorithm_mismatch",
            "protected alg (label 1) MUST be EdDSA (-8), ML-DSA-65 (-49) or ML-DSA-87 (-50)".into(),
        );
    };
    if !matches!(header(3), Some(Item::Text(ct)) if ct == CONTENT_TYPE) {
        return wrong_content_type();
    }
    let kid: &[u8] = match header(4) {
        Some(Item::Bytes(kid)) if kid_length_valid(alg, kid.len()) => kid,
        _ => return fail("envelope_kid_invalid", kid_rule(alg).into()),
    };
    if envelope.protected.len() != 3 {
        return fail(
            "envelope_protected_headers_invalid",
            "protected header MUST contain exactly alg, content type, and kid".into(),
        );
    }
    if envelope.payload != expected_payload {
        return fail(
            "envelope_payload_mismatch",
            "attached payload MUST equal the raw 32-byte Capsule ID".into(),
        );
    }
    let signature_size = cosekey::algorithm(alg).map_or(0, |a| a.signature_size);
    if envelope.signature.len() != signature_size {
        return fail(
            "envelope_signature_invalid",
            format!("signature MUST be {signature_size} bytes for alg {alg}"),
        );
    }

    let key = if alg == COSE_ALGORITHM_EDDSA {
        cosekey::Key {
            kty: cosekey::KTY_OKP,
            alg: 0,
            crv: cosekey::CRV_ED25519,
            public: kid.to_vec(),
        }
    } else {
        let Some(selected) = cosekey::select(kid, candidates) else {
            return fail(
                "envelope_key_unresolved",
                "no candidate key has the COSE Key Thumbprint in kid".into(),
            );
        };
        if selected.kty != cosekey::KTY_AKP || selected.alg != alg {
            return fail(
                "envelope_key_mismatch",
                format!(
                    "the key kid selects is kty {} alg {}; alg {alg} needs an AKP key with that alg",
                    selected.kty, selected.alg
                ),
            );
        }
        selected.clone()
    };
    let to_be_signed = sig_structure(&envelope.protected_raw, &envelope.payload);
    if !cosekey::verify(&key, alg, &to_be_signed, &envelope.signature) {
        return fail(
            "envelope_signature_invalid",
            format!("signature verification failed for alg {alg}"),
        );
    }
    VerificationResult {
        ok: true,
        alg,
        public_key: key.public,
        ..result
    }
}

/// The profile algorithm an `alg` header item names.
fn envelope_algorithm(header: Option<&Item>) -> Option<i64> {
    match header {
        Some(Item::Int(alg)) => cosekey::ALGORITHMS
            .iter()
            .map(|a| a.alg)
            .find(|a| i128::from(*a) == *alg),
        _ => None,
    }
}

/// Holds `kid` to the length `alg` fixes: the raw 32-byte key for EdDSA, a
/// 32-byte SHA-256 thumbprint for ML-DSA-65, and a 32-byte SHA-256 or 48-byte
/// SHA-384 (CNSA 2.0 profile) thumbprint for ML-DSA-87.
fn kid_length_valid(alg: i64, length: usize) -> bool {
    match alg {
        COSE_ALGORITHM_EDDSA | cosekey::ALG_MLDSA65 => length == 32,
        cosekey::ALG_MLDSA87 => length == 32 || length == 48,
        _ => false,
    }
}

fn kid_rule(alg: i64) -> &'static str {
    match alg {
        cosekey::ALG_MLDSA65 => {
            "protected kid (label 4) MUST be the 32-byte SHA-256 COSE Key Thumbprint of the ML-DSA-65 key"
        }
        cosekey::ALG_MLDSA87 => {
            "protected kid (label 4) MUST be the 32-byte SHA-256 or 48-byte SHA-384 COSE Key Thumbprint of the ML-DSA-87 key"
        }
        _ => "protected kid (label 4) MUST be the raw 32-byte Ed25519 public key",
    }
}

/// The RFC 9052 `Sig_structure` for COSE_Sign1 with empty external AAD, in
/// deterministic encoding.
fn sig_structure(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x84];
    push_head(&mut out, 3, b"Signature1".len() as u64);
    out.extend_from_slice(b"Signature1");
    push_head(&mut out, 2, protected.len() as u64);
    out.extend_from_slice(protected);
    out.push(0x40);
    push_head(&mut out, 2, payload.len() as u64);
    out.extend_from_slice(payload);
    out
}

fn push_head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    match n {
        0..=23 => out.push(m | n as u8),
        24..=0xff => out.extend_from_slice(&[m | 24, n as u8]),
        0x100..=0xffff => {
            out.push(m | 25);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(m | 26);
            out.extend_from_slice(&(n as u32).to_be_bytes());
        }
        _ => {
            out.push(m | 27);
            out.extend_from_slice(&n.to_be_bytes());
        }
    }
}

struct Envelope {
    protected_raw: Vec<u8>,
    protected: Vec<(i128, Item)>,
    payload: Vec<u8>,
    signature: Vec<u8>,
}

/// Whether `data` is an envelope under the SHA-384 content type (the CNSA 2.0
/// profile, which this crate does not implement). It is refused for that, not
/// for the length of the Capsule ID it is checked against.
fn is_sha384_envelope(data: &[u8]) -> bool {
    data.len() <= MAX_ENVELOPE_BYTES
        && decode_envelope(data).is_ok_and(|envelope| {
            envelope.protected.iter().any(|(label, value)| {
                *label == 3
                    && matches!(value, Item::Text(ct) if ct.strip_suffix("-sha384") == Some(CONTENT_TYPE))
            })
        })
}

fn decode_envelope(data: &[u8]) -> Result<Envelope, String> {
    let top = decode_all(data).map_err(|e| format!("decoding COSE_Sign1: {e}"))?;
    let Item::Tag(18, content) = top else {
        return Err("top-level CBOR tag MUST be COSE_Sign1 tag 18".into());
    };
    let Item::Array(items) = *content else {
        return Err("decoding COSE_Sign1 array: not an array".into());
    };
    let [protected, unprotected, payload, signature]: [Item; 4] = items
        .try_into()
        .map_err(|_| "COSE_Sign1 MUST contain four array elements".to_string())?;
    let protected_raw = match protected {
        Item::Bytes(b) if !b.is_empty() => b,
        _ => return Err("protected header MUST be a non-empty byte string".into()),
    };
    let protected = match decode_all(&protected_raw) {
        Ok(Item::Map(pairs)) => pairs
            .into_iter()
            .map(|(key, value)| match key {
                Item::Int(label) => Ok((label, value)),
                _ => Err("decoding protected header: labels MUST be integers".to_string()),
            })
            .collect::<Result<Vec<_>, _>>()?,
        Ok(_) => return Err("decoding protected header: not a map".into()),
        Err(e) => return Err(format!("decoding protected header: {e}")),
    };
    match unprotected {
        Item::Map(pairs) if pairs.is_empty() => {}
        Item::Map(_) => return Err("unprotected header MUST be an empty map".into()),
        _ => return Err("decoding unprotected header: not a map".into()),
    }
    let Item::Bytes(payload) = payload else {
        return Err("attached payload MUST be a byte string".into());
    };
    let Item::Bytes(signature) = signature else {
        return Err("signature MUST be a byte string".into());
    };
    Ok(Envelope {
        protected_raw,
        protected,
        payload,
        signature,
    })
}

/// Whether `data` is a COSE_Sign1 in the one form the evidence-interop
/// profile fixes for a `cll-checkpoint` (§6.2.1): CBOR tag 18 around a
/// four-element array whose unprotected header is an empty map. Read with
/// this module's strict reader; the signature is not checked here.
#[cfg(feature = "bundle")]
pub(crate) fn is_tagged_sign1_with_empty_unprotected(data: &[u8]) -> bool {
    let Ok(Item::Tag(18, content)) = decode_all(data) else {
        return false;
    };
    matches!(*content, Item::Array(ref items)
        if items.len() == 4 && matches!(&items[1], Item::Map(pairs) if pairs.is_empty()))
}

/// The CBOR data items this profile distinguishes. Floats and simple values
/// are only ever wrong here, so they collapse into `Other`, which keeps the
/// encoded bytes for map-key equality.
#[derive(Debug)]
pub(crate) enum Item {
    Int(i128),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Item>),
    Map(Vec<(Item, Item)>),
    Tag(u64, Box<Item>),
    Other(Vec<u8>),
}

/// CBOR value equality, for duplicate map keys. Map equality ignores entry
/// order; keys are unique within each map, so equal lengths and a match for
/// every entry make two maps equal.
impl PartialEq for Item {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Item::Int(a), Item::Int(b)) => a == b,
            (Item::Bytes(a), Item::Bytes(b)) | (Item::Other(a), Item::Other(b)) => a == b,
            (Item::Text(a), Item::Text(b)) => a == b,
            (Item::Array(a), Item::Array(b)) => a == b,
            (Item::Tag(n, a), Item::Tag(m, b)) => n == m && a == b,
            (Item::Map(a), Item::Map(b)) => {
                a.len() == b.len() && a.iter().all(|entry| b.contains(entry))
            }
            _ => false,
        }
    }
}

fn decode_all(data: &[u8]) -> Result<Item, String> {
    decode_with(data, true)
}

/// Reads one item without requiring shortest-form arguments or floats, as a
/// COSE_Key is read: Go's decoder takes any definite-length encoding of a key
/// and the thumbprint is computed from the parsed fields, so an equivalent
/// encoding of the same key must select the same candidate.
pub(crate) fn decode_all_lenient(data: &[u8]) -> Result<Item, String> {
    decode_with(data, false)
}

fn decode_with(data: &[u8], shortest: bool) -> Result<Item, String> {
    let mut reader = Reader {
        data,
        offset: 0,
        shortest,
        containers: 0,
    };
    let item = reader.item(0)?;
    if reader.offset != data.len() {
        return Err("trailing CBOR data".into());
    }
    Ok(item)
}

struct Reader<'a> {
    data: &'a [u8],
    offset: usize,
    /// Reject arguments and floats not in their shortest form. The lenient
    /// reader (a COSE_Key) instead follows Go's cosekey decoder: at most four
    /// levels of arrays and maps, and no unsigned integer above int64.
    shortest: bool,
    containers: usize,
}

impl Reader<'_> {
    fn take(&mut self, n: u64) -> Result<&[u8], String> {
        let n = usize::try_from(n).map_err(|_| "CBOR length overflow".to_string())?;
        let end = self
            .offset
            .checked_add(n)
            .filter(|end| *end <= self.data.len())
            .ok_or("truncated CBOR")?;
        let bytes = &self.data[self.offset..end];
        self.offset = end;
        Ok(bytes)
    }

    /// Reads one initial byte and its argument, rejecting any argument not in
    /// its shortest form. For major type 7 it validates the simple value or
    /// float and returns a zero argument.
    fn head(&mut self) -> Result<(u8, u64), String> {
        let first = self.take(1)?[0];
        let (major, info) = (first >> 5, first & 31);
        let width = match info {
            0..=23 => return Ok((major, u64::from(info))),
            24..=27 => 1usize << (info - 24),
            31 => return Err("indefinite-length CBOR is not allowed".into()),
            _ => return Err("reserved CBOR additional information".into()),
        };
        let arg = self
            .take(width as u64)?
            .iter()
            .fold(0u64, |arg, byte| arg << 8 | u64::from(*byte));
        if major == 7 {
            let shortest = match info {
                24 if arg < 32 => {
                    return Err("CBOR simple value below 32 in the two-byte form".into())
                }
                26 => {
                    let value = f64::from(f32::from_bits(arg as u32));
                    !value.is_nan() && !fits_half(value)
                }
                27 => {
                    let value = f64::from_bits(arg);
                    !value.is_nan() && f64::from(value as f32) != value
                }
                _ => true,
            };
            if self.shortest && !shortest {
                return Err("CBOR float is not in its shortest form".into());
            }
            return Ok((major, 0));
        }
        if self.shortest && arg < [24, 1 << 8, 1 << 16, 1 << 32][usize::from(info - 24)] {
            return Err("CBOR argument is not in its shortest form".into());
        }
        Ok((major, arg))
    }

    fn item(&mut self, depth: usize) -> Result<Item, String> {
        if depth > MAX_NESTED_LEVELS {
            return Err("CBOR nesting exceeds the limit".into());
        }
        let start = self.offset;
        let (major, arg) = self.head()?;
        Ok(match major {
            0 if !self.shortest && arg > i64::MAX as u64 => {
                return Err("CBOR integer overflows int64".into())
            }
            0 => Item::Int(i128::from(arg)),
            1 => Item::Int(-1 - i128::from(arg)),
            2 => Item::Bytes(self.take(arg)?.to_vec()),
            3 => Item::Text(
                String::from_utf8(self.take(arg)?.to_vec())
                    .map_err(|_| "CBOR text is not UTF-8".to_string())?,
            ),
            4 | 5 if !self.shortest && self.containers >= LENIENT_MAX_CONTAINERS => {
                return Err("CBOR nesting exceeds the limit".into())
            }
            4 => {
                if arg > MAX_ARRAY_ELEMENTS {
                    return Err("CBOR array exceeds the element limit".into());
                }
                self.containers += 1;
                let mut items = Vec::new();
                for _ in 0..arg {
                    items.push(self.item(depth + 1)?);
                }
                self.containers -= 1;
                Item::Array(items)
            }
            5 => {
                self.containers += 1;
                if arg > MAX_MAP_PAIRS {
                    return Err("CBOR map exceeds the pair limit".into());
                }
                let mut pairs: Vec<(Item, Item)> = Vec::new();
                for _ in 0..arg {
                    let key = self.item(depth + 1)?;
                    if pairs.iter().any(|(k, _)| *k == key) {
                        return Err("duplicate CBOR map key".into());
                    }
                    let value = self.item(depth + 1)?;
                    pairs.push((key, value));
                }
                self.containers -= 1;
                Item::Map(pairs)
            }
            // A COSE_Key (lenient reader) may carry a tagged optional field.
            6 if depth > 0 && self.shortest => {
                return Err("only the outer COSE_Sign1 may carry a CBOR tag".into())
            }
            6 => Item::Tag(arg, Box::new(self.item(depth + 1)?)),
            // Simple values and floats: `head` already consumed their bytes.
            _ => Item::Other(self.data[start..self.offset].to_vec()),
        })
    }
}

/// Whether `value` is exactly representable as an IEEE 754 half-precision
/// float, so that a wider encoding of it is not the shortest.
fn fits_half(value: f64) -> bool {
    let magnitude = value.abs();
    if value.is_infinite() || magnitude == 0.0 {
        return true;
    }
    if magnitude > 65504.0 {
        return false;
    }
    // Normal halves (at least 2^-14) carry 11 significant bits; subnormals are
    // multiples of 2^-24. Every f32 is a normal f64, so its exponent field is
    // exact.
    let exponent = ((magnitude.to_bits() >> 52) & 0x7ff) as i32 - 1023;
    let scaled = if exponent >= -14 {
        magnitude * 2f64.powi(10 - exponent)
    } else {
        magnitude * 2f64.powi(24)
    };
    scaled == scaled.trunc()
}

// ---- a record's producer signature -------------------------------------------

/// [`verify_record_signature`]: the envelope verifies under `key_id`.
pub const AUTHORED: &str = "authored";
/// [`verify_record_signature`]: neither `signature` nor `key_id` is present.
pub const UNCLAIMED: &str = "unclaimed";
/// [`verify_record_signature`]: a half claim, or an envelope that does not
/// verify.
pub const INVALID: &str = "invalid";
/// [`verify_record_signature`]: a well-formed ML-DSA envelope whose `kid` no
/// candidate key matches (`envelope_key_unresolved`), with a `key_id` that
/// could name that key: the signature could not be checked. Never a pass, and
/// not a forgery (AAC -07 Key discovery).
pub const UNCHECKED: &str = "unchecked";

/// Decodes hex digit pairs, either case, with no whitespace
/// (`(?:[0-9a-fA-F]{2})+`): the form of a record's `signature` and `key_id`.
pub(crate) fn hex_pairs(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    hex::decode(text).ok()
}

/// The Capsule ID a record declares by its `canonicalization_id`. Only `jcs`
/// is supported: it commits every member but `capsule_id` and the local-only
/// envelope fields. The withdrawn `jcs-n`, an absent or null value and any
/// other value cannot be recomputed.
fn record_capsule_id(record: &Map<String, Value>) -> Result<String, String> {
    match record.get("canonicalization_id") {
        Some(Value::String(s)) if s == "jcs" => {}
        Some(other) => {
            return Err(format!(
                "cannot compute capsule_id with canonicalization_id {other}"
            ))
        }
        None => return Err("cannot compute capsule_id without a canonicalization_id".to_string()),
    }
    // A declared digest_alg is never SHA-256, and this crate does not implement
    // the CNSA 2.0 profile, whose Capsule ID is a SHA-384 digest.
    if let Some(declared) = record.get("digest_alg") {
        return Err(format!("digest_alg {declared} is not supported"));
    }
    let mut canonical = Map::with_capacity(record.len());
    for (key, value) in record {
        if key == "capsule_id" || is_local_only_field(key) {
            continue;
        }
        canonical.insert(key.clone(), value.clone());
    }
    json_digest(&Value::Object(canonical)).map_err(|e| e.to_string())
}

/// Grades a record's producer signature: [`AUTHORED`], [`UNCLAIMED`],
/// [`INVALID`] or [`UNCHECKED`] (Python `verify_record_signature`).
///
/// `signature` is the hex Producer Envelope and `key_id` the hex raw Ed25519
/// public key. Neither present is unclaimed (an unsigned record, not a
/// forgery). One without the other, or an envelope that does not verify under
/// `key_id` over the Capsule ID recomputed from the record's own content
/// (`jcs`), is invalid. The carried `capsule_id` is
/// not read. An ML-DSA envelope whose `kid` no candidate matches is unchecked
/// when `key_id` could name that key; a candidate of the wrong `kty` or `alg`
/// is invalid. The messages are empty unless the verdict is invalid or
/// unchecked; their text
/// is not part of any contract. A record that nests arrays and objects
/// deeper than 128 levels is invalid. Never panics.
pub fn verify_record_signature(record: &Value) -> (&'static str, Vec<String>) {
    verify_record_signature_with_keys(record, &[])
}

/// [`verify_record_signature`] with caller-supplied candidate keys for an
/// ML-DSA envelope. `key_id` is the hex of the key the envelope names: the raw
/// Ed25519 public key for -8, and for -49 and -50 the RFC 9679 COSE Key
/// Thumbprint of the verified AKP key, 32 bytes (SHA-256) or, for -50, 48
/// bytes (SHA-384, the CNSA 2.0 profile).
pub fn verify_record_signature_with_keys(
    record: &Value,
    candidates: &[cosekey::Key],
) -> (&'static str, Vec<String>) {
    let (verdict, messages, _) = grade_record(record, candidates);
    (verdict, messages)
}

/// The envelope verification of an [`AUTHORED`] record, whose `alg` and
/// `public_key` are the key that signed it, whichever form `key_id` names it
/// in; `None` for any other verdict.
#[cfg(feature = "bundle")]
pub(crate) fn record_signer(
    record: &Value,
    candidates: &[cosekey::Key],
) -> Option<VerificationResult> {
    grade_record(record, candidates).2
}

/// The protected `kid` header of a producer envelope. It verifies nothing:
/// after [`verify_with_keys`] succeeds on the same bytes, it is the `key_id` a
/// record carrying them states.
pub(crate) fn protected_kid(data: &[u8]) -> Option<Vec<u8>> {
    protected_header(data)?
        .into_iter()
        .find_map(|(label, value)| match value {
            Item::Bytes(kid) if label == 4 => Some(kid),
            _ => None,
        })
}

/// The protected `alg` of a producer envelope, when the profile knows it. It
/// verifies nothing.
fn protected_alg(data: &[u8]) -> Option<i64> {
    let header = protected_header(data)?;
    envelope_algorithm(header.iter().find(|(label, _)| *label == 1).map(|(_, v)| v))
}

fn protected_header(data: &[u8]) -> Option<Vec<(i128, Item)>> {
    if data.len() > MAX_ENVELOPE_BYTES {
        return None;
    }
    Some(decode_envelope(data).ok()?.protected)
}

/// The protected `alg` and `kid` of an envelope of this profile's shape, when
/// the profile knows the alg. It verifies nothing.
#[cfg(feature = "strict")]
pub(crate) fn protected_alg_and_kid(data: &[u8]) -> Option<(i64, Vec<u8>)> {
    Some((protected_alg(data)?, protected_kid(data)?))
}

/// Whether `key_id` could name the key an unresolved envelope's `kid` names,
/// with no key to check: a thumbprint length its alg allows (SHA-384 for -50
/// only), equal to `kid` under `kid`'s own hash. Under the other hash
/// (ML-DSA-87 only) it cannot be told apart without the key.
fn key_id_could_bind(key_id: &[u8], data: &[u8]) -> bool {
    let (Some(alg), Some(kid)) = (protected_alg(data), protected_kid(data)) else {
        return false;
    };
    let Some(hash) = cosekey::ThumbprintHash::for_kid_length(key_id.len()) else {
        return false;
    };
    if hash == cosekey::ThumbprintHash::Sha384 && alg != cosekey::ALG_MLDSA87 {
        return false;
    }
    key_id.len() != kid.len() || key_id == kid.as_slice()
}

/// [`verify_record_signature_with_keys`] with the envelope's verification,
/// which is present only for an [`AUTHORED`] record.
fn grade_record(
    record: &Value,
    candidates: &[cosekey::Key],
) -> (&'static str, Vec<String>, Option<VerificationResult>) {
    // Before any recursive work (clone, JCS) on caller input.
    if crate::json::exceeds_max_depth(record) {
        return (
            INVALID,
            vec!["record nests arrays and objects deeper than 128 levels".to_string()],
            None,
        );
    }
    let record = match record.as_object() {
        Some(r) => r,
        None => return (INVALID, vec!["not a mapping".to_string()], None),
    };
    let cid = match record.get("capsule_id") {
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
        None => "<none>".to_string(),
    };
    let has_signature = record.contains_key("signature");
    let has_key_id = record.contains_key("key_id");
    if !has_signature && !has_key_id {
        return (UNCLAIMED, Vec::new(), None);
    }
    if has_signature != has_key_id {
        return (
            INVALID,
            vec![format!(
                "capsule_id={cid}: only one of signature/key_id present -- malformed producer envelope"
            )],
            None,
        );
    }
    let malformed = |detail: &str| {
        (
            INVALID,
            vec![format!(
                "capsule_id={cid}: producer envelope malformed: {detail}"
            )],
            None,
        )
    };
    let hex_member = |name: &str| record.get(name)?.as_str().and_then(hex_pairs);
    let (envelope, key) = match (hex_member("signature"), hex_member("key_id")) {
        (Some(envelope), Some(key)) => (envelope, key),
        (None, _) => return malformed("signature is not hex"),
        (_, None) => return malformed("key_id is not hex"),
    };
    let capsule_id = match record_capsule_id(record) {
        Ok(id) => id,
        Err(e) => return malformed(&e),
    };
    let result = verify_with_keys(&capsule_id, &envelope, candidates);
    if result.ok && key_id_binds(&key, &result) {
        return (AUTHORED, Vec::new(), Some(result));
    }
    if let Some(finding) = result.findings.first() {
        let message = |what: &str| {
            vec![format!(
                "capsule_id={cid}: producer envelope key {what} ({}): {}",
                finding.code, finding.detail
            )]
        };
        match finding.code.as_str() {
            // No candidate key: the signature could not be checked, which AAC
            // -07 Key discovery reports apart from an invalid one.
            "envelope_key_unresolved" if key_id_could_bind(&key, &envelope) => {
                return (UNCHECKED, message("not resolved"), None);
            }
            "envelope_key_mismatch" => return (INVALID, message("error"), None),
            _ => {}
        }
    }
    (
        INVALID,
        vec![format!(
            "capsule_id={cid}: self-attested producer signature does not verify against key_id -- \
             content, signature, or key_id was tampered or forged"
        )],
        None,
    )
}

/// Whether `key_id` names the key a verified envelope was checked under: the
/// raw key for -8, the AKP thumbprint, in the hash `key_id`'s length selects
/// (SHA-384 for -50 only), for -49 and -50.
fn key_id_binds(key_id: &[u8], result: &VerificationResult) -> bool {
    if result.alg == COSE_ALGORITHM_EDDSA {
        return key_id == result.public_key;
    }
    let Some(hash) = cosekey::ThumbprintHash::for_kid_length(key_id.len()) else {
        return false;
    };
    if hash == cosekey::ThumbprintHash::Sha384 && result.alg != cosekey::ALG_MLDSA87 {
        return false;
    }
    let akp = cosekey::Key {
        kty: cosekey::KTY_AKP,
        alg: result.alg,
        crv: 0,
        public: result.public_key.clone(),
    };
    cosekey::thumbprint(&akp, hash).is_some_and(|t| t == key_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_indefinite_length_and_trailing_data() {
        assert!(decode_all(&[0x9f, 0xff]).is_err());
        assert!(decode_all(&[0x01, 0x02]).is_err());
        assert!(decode_all(&[0xa2, 0x01, 0x01, 0x01, 0x02]).is_err());
    }

    #[test]
    fn fits_half_matches_ieee_half_precision() {
        let p = |e: i32| 2f64.powi(e);
        for (value, want) in [
            (0.0, true),
            (-0.0, true),
            (f64::INFINITY, true),
            (-8.0, true),
            (65504.0, true),
            (65520.0, false),
            (1.0 + p(-10), true),
            (1.0 + p(-11), false),
            (p(-14), true),
            (p(-14) + p(-24), true),
            (p(-24), true),
            (p(-25), false),
            (3.0 * p(-25), false),
            (f64::from(1.1f32), false),
            (-f64::from(f32::MAX), false),
            (f64::from(f32::from_bits(1)), false),
        ] {
            assert_eq!(fits_half(value), want, "{value:e}");
        }
    }

    #[test]
    fn rejects_non_shortest_heads_and_nested_tags() {
        for encoded in [
            &[0x18, 0x17][..],
            &[0x19, 0x00, 0xff],
            &[0x5a, 0, 0, 0xff, 0xff],
            &[0xfa, 0x3f, 0x80, 0, 0],
            &[0xf8, 0x10],
            &[0x81, 0xc6, 0x00],
        ] {
            assert!(decode_all(encoded).is_err(), "{encoded:02x?}");
        }
        for encoded in [
            &[0x18, 0x18][..],
            &[0xf9, 0x3c, 0x00],
            &[0xfa, 0x3f, 0x8c, 0xcc, 0xcd],
            &[0xc6, 0x00],
        ] {
            assert!(decode_all(encoded).is_ok(), "{encoded:02x?}");
        }
    }

    #[test]
    fn a_deeply_nested_record_is_invalid_without_recursing() {
        use crate::json::deep;
        for (signed, nested) in [
            (true, deep::array(1_000_000)),
            (false, deep::object(1_000_000)),
            (true, deep::array(129)),
        ] {
            let mut record = Map::new();
            if signed {
                record.insert("signature".into(), Value::String("00".into()));
                record.insert("key_id".into(), Value::String("00".into()));
            }
            record.insert("deep".into(), nested);
            let record = Value::Object(record);
            let (verdict, messages) = verify_record_signature(&record);
            assert_eq!(verdict, INVALID);
            assert!(messages[0].contains("deeper than 128"), "{messages:?}");
            deep::dismantle(record);
        }
        // 128 levels are read as usual.
        let mut record = Map::new();
        record.insert("deep".into(), deep::array(127));
        let record = Value::Object(record);
        assert_eq!(verify_record_signature(&record).0, UNCLAIMED);
        deep::dismantle(record);
    }

    #[test]
    fn record_signature_edges() {
        use serde_json::json;
        assert_eq!(verify_record_signature(&json!([1])).0, INVALID);
        assert_eq!(
            verify_record_signature(&json!({"capsule_id": "x"})),
            (UNCLAIMED, vec![])
        );
        let half = verify_record_signature(&json!({"key_id": "00"}));
        assert_eq!(half.0, INVALID);
        assert!(!half.1.is_empty());
        for record in [
            json!({"canonicalization_id": "as-transmitted", "signature": "d2", "key_id": "00"}),
            json!({"canonicalization_id": 4, "signature": "d2", "key_id": "00"}),
            json!({"canonicalization_id": "jcs", "x": 1.5, "signature": "d2", "key_id": "00"}),
            json!({"canonicalization_id": "jcs", "signature": 7, "key_id": "00"}),
            json!({"canonicalization_id": "jcs", "signature": "zz", "key_id": "00"}),
            json!({"canonicalization_id": "jcs", "signature": "d2 84", "key_id": "11"}),
            json!({"canonicalization_id": "jcs", "signature": "", "key_id": "11"}),
            json!({"canonicalization_id": "jcs", "signature": "d2", "key_id": "1"}),
        ] {
            let (verdict, messages) = verify_record_signature(&record);
            assert_eq!(verdict, INVALID, "{record}");
            assert!(!messages.is_empty(), "{record}");
        }
    }

    #[test]
    fn rejects_bad_inputs_without_panicking() {
        let id = "00".repeat(32);
        assert_eq!(verify("ABC", &[]).findings[0].code, "capsule_id_malformed");
        assert_eq!(verify(&id, &[0xd2]).findings[0].code, "envelope_malformed");
        assert_eq!(
            verify(&id, &vec![0; 9000]).findings[0].code,
            "envelope_too_large"
        );
        let mut deep = vec![0x81; 20];
        deep.push(0x00);
        assert_eq!(verify(&id, &deep).findings[0].code, "envelope_malformed");
    }
}
