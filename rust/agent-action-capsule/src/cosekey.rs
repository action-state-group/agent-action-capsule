//! The COSE_Key public keys a Producer Envelope is verified under, and their
//! COSE Key Thumbprints (RFC 9679). Port of `go/cosekey`. Two key types: OKP
//! with crv Ed25519 (RFC 9053) and AKP for ML-DSA-65 and ML-DSA-87 (RFC 9964).
//!
//! One table, [`ALGORITHMS`], holds every signature algorithm the Producer
//! Envelope profile verifies; accepting another AKP algorithm later is one
//! more row.

use crate::envelope::{decode_all_lenient, Item};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use ml_dsa::{MlDsa65, MlDsa87};
use sha2::{Digest, Sha256, Sha384};

/// COSE key type OKP (RFC 9053).
pub const KTY_OKP: i64 = 1;
/// COSE key type AKP (RFC 9964).
pub const KTY_AKP: i64 = 7;
/// COSE curve Ed25519.
pub const CRV_ED25519: i64 = 6;
/// COSE algorithm EdDSA.
pub const ALG_EDDSA: i64 = -8;
/// COSE algorithm Ed25519 (RFC 9864), a receipt alg beside EdDSA (-8). It is
/// not in the Producer Envelope algorithm table, which stays at -8.
pub const ALG_ED25519: i64 = -19;
/// COSE algorithm ML-DSA-65.
pub const ALG_MLDSA65: i64 = -49;
/// COSE algorithm ML-DSA-87.
pub const ALG_MLDSA87: i64 = -50;

const MAX_KEY_BYTES: usize = 8192;
// COSE_Key labels: -1 is crv for OKP and pub for AKP, -2 is x for OKP and
// priv for AKP, -4 is d for OKP.
const LABEL_KTY: i128 = 1;
const LABEL_ALG: i128 = 3;
const LABEL_M1: i128 = -1;
const LABEL_M2: i128 = -2;
const LABEL_D: i128 = -4;

/// One signature algorithm the Producer Envelope profile verifies.
pub struct Algorithm {
    pub alg: i64,
    /// The key type that verifies it.
    pub kty: i64,
    pub public_key_size: usize,
    pub signature_size: usize,
}

/// The algorithms the profile verifies, with the sizes FIPS 204 and RFC 8032
/// fix for each.
pub const ALGORITHMS: [Algorithm; 3] = [
    Algorithm {
        alg: ALG_EDDSA,
        kty: KTY_OKP,
        public_key_size: 32,
        signature_size: 64,
    },
    Algorithm {
        alg: ALG_MLDSA65,
        kty: KTY_AKP,
        public_key_size: 1952,
        signature_size: 3309,
    },
    Algorithm {
        alg: ALG_MLDSA87,
        kty: KTY_AKP,
        public_key_size: 2592,
        signature_size: 4627,
    },
];

/// The table row for `alg`, if the profile verifies it.
pub fn algorithm(alg: i64) -> Option<&'static Algorithm> {
    ALGORITHMS.iter().find(|a| a.alg == alg)
}

/// One public COSE_Key. `public` is the OKP x coordinate or the AKP pub
/// parameter. `alg` is zero when an OKP key carries none; an AKP key always
/// carries one (RFC 9964 section 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    pub kty: i64,
    pub alg: i64,
    pub crv: i64,
    pub public: Vec<u8>,
}

/// The hash a thumbprint `kid` of this length was computed with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThumbprintHash {
    Sha256,
    Sha384,
}

impl ThumbprintHash {
    /// SHA-256 for 32 bytes, SHA-384 for 48 (the CNSA 2.0 profile), else none.
    pub fn for_kid_length(length: usize) -> Option<Self> {
        match length {
            32 => Some(Self::Sha256),
            48 => Some(Self::Sha384),
            _ => None,
        }
    }
}

/// Parses one public COSE_Key: a CBOR map with integer labels, kty OKP (crv
/// Ed25519, a 32-byte x) or AKP (alg -49 or -50, pub of the length the alg
/// fixes). A key carrying private material is refused. Never panics.
///
/// The reader follows Go's decoder for the encodings a key can take (any
/// definite-length integer form, tags around the key or an unread field, at
/// most four array and map levels, no unsigned integer above int64). It is
/// not a copy of that decoder: tag content rules (tag 0 over text, tag 55799
/// around a read field) and stacked-tag budgets differ for exotic encodings.
/// Both only affect whether a key parses, never the verdict for a key both
/// accept; a key published as a plain deterministic COSE_Key parses the same
/// in both.
pub fn parse(data: &[u8]) -> Result<Key, String> {
    if data.is_empty() || data.len() > MAX_KEY_BYTES {
        return Err("COSE_Key size is invalid".into());
    }
    let mut item = decode_all_lenient(data)
        .map_err(|e| format!("COSE_Key is not a map with integer labels: {e}"));
    // Go's decoder reads through any tags around the key.
    while let Ok(Item::Tag(_, content)) = item {
        item = Ok(*content);
    }
    let pairs = match item {
        Ok(Item::Map(pairs)) => pairs,
        Ok(_) => return Err("COSE_Key is not a map".into()),
        Err(e) => return Err(e),
    };
    let mut fields: Vec<(i128, Item)> = Vec::with_capacity(pairs.len());
    for (label, value) in pairs {
        match label {
            Item::Int(label) => fields.push((label, value)),
            _ => return Err("COSE_Key is not a map with integer labels".into()),
        }
    }
    let get = |label: i128| fields.iter().find(|(l, _)| *l == label).map(|(_, v)| v);
    let int = |label: i128| match get(label) {
        Some(Item::Int(v)) => i64::try_from(*v).ok(),
        _ => None,
    };
    let bytes = |label: i128| match get(label) {
        Some(Item::Bytes(v)) => Some(v.clone()),
        _ => None,
    };
    let kty = int(LABEL_KTY).ok_or("COSE_Key kty (1) is missing or not an integer")?;
    let alg = match get(LABEL_ALG) {
        None => 0,
        Some(_) => int(LABEL_ALG).ok_or("COSE_Key alg (3) is not an integer")?,
    };
    match kty {
        KTY_OKP => {
            if get(LABEL_D).is_some() {
                return Err("COSE_Key carries private key material (d)".into());
            }
            let crv = int(LABEL_M1)
                .filter(|crv| *crv == CRV_ED25519)
                .ok_or("OKP COSE_Key crv (-1) is not Ed25519 (6)")?;
            let public = bytes(LABEL_M2)
                .filter(|x| x.len() == 32)
                .ok_or("OKP COSE_Key x (-2) is not 32 bytes")?;
            if alg != 0 && alg != ALG_EDDSA && alg != ALG_ED25519 {
                return Err("OKP COSE_Key alg is not EdDSA (-8) or Ed25519 (-19)".into());
            }
            Ok(Key {
                kty,
                alg,
                crv,
                public,
            })
        }
        KTY_AKP => {
            if get(LABEL_M2).is_some() {
                return Err("COSE_Key carries private key material (priv)".into());
            }
            let size = algorithm(alg)
                .filter(|a| a.kty == KTY_AKP)
                .map(|a| a.public_key_size)
                .ok_or("AKP COSE_Key alg (3) is not ML-DSA-65 (-49) or ML-DSA-87 (-50)")?;
            let public = bytes(LABEL_M1)
                .filter(|p| p.len() == size)
                .ok_or_else(|| format!("AKP COSE_Key pub (-1) is not {size} bytes"))?;
            Ok(Key {
                kty,
                alg,
                crv: 0,
                public,
            })
        }
        _ => Err(format!("COSE_Key kty {kty} is not OKP (1) or AKP (7)")),
    }
}

/// The RFC 9679 COSE Key Thumbprint of `key` under `hash`: the hash of the
/// deterministically encoded map of the key type's required parameters, kty,
/// crv and x for OKP and kty, alg and pub for AKP (RFC 9964 section 6), in
/// bytewise order of their encoded labels: OKP 1, -1, -2; AKP 1, 3, -1.
pub fn thumbprint(key: &Key, hash: ThumbprintHash) -> Option<Vec<u8>> {
    let mut input = vec![0xa3];
    match key.kty {
        KTY_OKP => {
            push_int(&mut input, 0x01, KTY_OKP);
            push_int(&mut input, 0x20, key.crv);
            push_bytes(&mut input, 0x21, &key.public);
        }
        KTY_AKP => {
            push_int(&mut input, 0x01, KTY_AKP);
            push_int(&mut input, 0x03, key.alg);
            push_bytes(&mut input, 0x20, &key.public);
        }
        _ => return None,
    }
    Some(match hash {
        ThumbprintHash::Sha256 => Sha256::digest(&input).to_vec(),
        ThumbprintHash::Sha384 => Sha384::digest(&input).to_vec(),
    })
}

/// The first candidate whose thumbprint, under the hash `kid`'s length
/// selects, equals `kid`; none when no candidate matches or the length
/// selects no hash.
pub fn select<'a>(kid: &[u8], candidates: &'a [Key]) -> Option<&'a Key> {
    let hash = ThumbprintHash::for_kid_length(kid.len())?;
    candidates
        .iter()
        .find(|c| thumbprint(c, hash).is_some_and(|t| t == kid))
}

/// Checks `signature` over `message` under `key` for `alg`. False, never an
/// error, when `alg` does not fit the key: an OKP key verifies only EdDSA (-8 or -19) and
/// an AKP key only its own alg. ML-DSA uses the empty context; a key or
/// signature of the wrong length for `alg` is false, never a panic.
pub fn verify(key: &Key, alg: i64, message: &[u8], signature: &[u8]) -> bool {
    // -19 is an Ed25519 receipt alg; it verifies as -8 does.
    let alg = if alg == ALG_ED25519 { ALG_EDDSA } else { alg };
    let Some(row) = algorithm(alg) else {
        return false;
    };
    if key.kty != row.kty
        || key.public.len() != row.public_key_size
        || signature.len() != row.signature_size
    {
        return false;
    }
    match alg {
        ALG_EDDSA => {
            let (Ok(public), Ok(signature)) = (
                <[u8; 32]>::try_from(key.public.as_slice()),
                <[u8; 64]>::try_from(signature),
            ) else {
                return false;
            };
            // RFC 8032 cofactorless verification, as Go's ed25519.Verify, but
            // a key of small order (in any encoding, which `from_bytes`
            // reduces) verifies a forged signature over any message, so it
            // is refused (#322).
            VerifyingKey::from_bytes(&public)
                .map(|k| {
                    !k.is_weak()
                        && k.verify(message, &Signature::from_bytes(&signature))
                            .is_ok()
                })
                .unwrap_or(false)
        }
        ALG_MLDSA65 if key.alg == alg => verify_mldsa::<MlDsa65>(key, message, signature),
        ALG_MLDSA87 if key.alg == alg => verify_mldsa::<MlDsa87>(key, message, signature),
        _ => false,
    }
}

fn verify_mldsa<P: ml_dsa::MlDsaParams>(key: &Key, message: &[u8], signature: &[u8]) -> bool {
    let Ok(encoded) = ml_dsa::EncodedVerifyingKey::<P>::try_from(key.public.as_slice()) else {
        return false;
    };
    let Ok(signature) = ml_dsa::Signature::<P>::try_from(signature) else {
        return false;
    };
    ml_dsa::VerifyingKey::<P>::decode(&encoded).verify_with_context(message, &[], &signature)
}

fn push_head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major;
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

/// Appends the label byte, then `v` as a CBOR integer.
fn push_int(out: &mut Vec<u8>, label: u8, v: i64) {
    out.push(label);
    if v < 0 {
        push_head(out, 0x20, (-1 - v) as u64);
    } else {
        push_head(out, 0x00, v as u64);
    }
}

fn push_bytes(out: &mut Vec<u8>, label: u8, b: &[u8]) {
    out.push(label);
    push_head(out, 0x40, b.len() as u64);
    out.extend_from_slice(b);
}
