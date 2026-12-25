//! The `record-keys/v1` extension of the Evidence Bundle (-05): the ML-DSA
//! public keys a Bundle's record signatures name. The twin of
//! `go/bundle/record_keys.go`.

use std::collections::HashSet;

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::{cosekey, envelope};

/// The extension kind.
pub const RECORD_KEYS_KIND: &str = "record-keys/v1";

const MAX_RECORD_KEYS: usize = 16;
// The longest hex an ML-DSA-87 COSE_Key and a Producer Envelope (8192 octets)
// can be: nothing longer is decoded here.
const MAX_KEY_HEX: usize = 2 * (2592 + 16);
const MAX_ENVELOPE_HEX: usize = 2 * 8192;
const ALG_EDDSA: i64 = -8;

/// Where the ML-DSA key of a verified record signature came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySource {
    /// The caller supplied it.
    Caller,
    /// The Bundle carries it in `record-keys/v1`. It shows only that the key
    /// the record names signed the record, never whose key it is.
    Bundle,
}

/// An entry of `cose_keys` that was not used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IgnoredKey {
    pub index: usize,
    /// `malformed`, `duplicate` or `unnamed`.
    pub reason: &'static str,
}

/// What a `record-keys/v1` block held that was not used. The block never fails
/// a record or the Bundle.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecordKeys {
    /// Not an object with a `cose_keys` array of one to 16 entries.
    pub malformed_block: bool,
    pub ignored: Vec<IgnoredKey>,
}

/// The protected alg and kid of a record's envelope, verifying nothing.
fn header_of(record: &Value) -> Option<(i64, Vec<u8>)> {
    let text = record.get("signature")?.as_str()?;
    if text.len() > MAX_ENVELOPE_HEX {
        return None;
    }
    envelope::protected_alg_and_kid(&envelope::hex_pairs(text)?)
}

/// An entry that is the lowercase hex of an ML-DSA-65 or ML-DSA-87 public
/// COSE_Key holding exactly kty, alg and pub, deterministically encoded.
fn carried_key(entry: &Value) -> Option<cosekey::Key> {
    let text = entry.as_str()?;
    if text.len() > MAX_KEY_HEX || text.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    let data = envelope::hex_pairs(text)?;
    let key = cosekey::parse(&data).ok()?;
    // The thumbprint is over the deterministic kty, alg, pub encoding, so an
    // entry holding anything else does not hash to it. An OKP key's thumbprint
    // is over kty, crv and x, so only an AKP key is taken.
    let print = cosekey::thumbprint(&key, cosekey::ThumbprintHash::for_kid_length(32)?)?;
    (key.kty == cosekey::KTY_AKP && print == Sha256::digest(&data).to_vec()).then_some(key)
}

/// Whether an envelope with this header names `key`.
fn selects(key: &cosekey::Key, header: &(i64, Vec<u8>)) -> bool {
    header.0 == key.alg && cosekey::select(&header.1, std::slice::from_ref(key)).is_some()
}

/// The keys to grade each record under.
pub(super) struct Keys<'a> {
    caller: &'a [cosekey::Key],
    /// Each carried key a record names, with the caller's keys and then it.
    /// Built once, so no record copies the caller's keys.
    lists: Vec<(cosekey::Key, Vec<cosekey::Key>)>,
}

impl<'a> Keys<'a> {
    /// The block's keys that a record signature names, and what was ignored.
    /// The report is `None` when the Bundle carries no such block.
    pub(super) fn read(
        bundle: &Map<String, Value>,
        caller: &'a [cosekey::Key],
    ) -> (Self, Option<RecordKeys>) {
        let none = Keys {
            caller,
            lists: Vec::new(),
        };
        let Some(block) = bundle
            .get("extensions")
            .and_then(|e| e.get(RECORD_KEYS_KIND))
        else {
            return (none, None);
        };
        let entries = match block.get("cose_keys").and_then(Value::as_array) {
            Some(e) if (1..=MAX_RECORD_KEYS).contains(&e.len()) => e,
            _ => {
                let report = RecordKeys {
                    malformed_block: true,
                    ignored: Vec::new(),
                };
                return (none, Some(report));
            }
        };
        let headers: HashSet<(i64, Vec<u8>)> = bundle
            .get("records")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(header_of)
            .collect();
        let mut lists = Vec::new();
        let mut report = RecordKeys::default();
        let mut seen = HashSet::new();
        for (index, entry) in entries.iter().enumerate() {
            let reason = match carried_key(entry) {
                None => "malformed",
                Some(_) if !seen.insert(entry.as_str()) => "duplicate",
                Some(key) if !headers.iter().any(|h| selects(&key, h)) => "unnamed",
                Some(key) => {
                    let mut list = caller.to_vec();
                    list.push(key.clone());
                    lists.push((key, list));
                    continue;
                }
            };
            report.ignored.push(IgnoredKey { index, reason });
        }
        (Keys { caller, lists }, Some(report))
    }

    /// The caller's keys, then the carried key `record`'s envelope names, if
    /// any. The first match is used, so the caller's wins.
    pub(super) fn for_record(&self, record: &Value) -> &[cosekey::Key] {
        if self.lists.is_empty() {
            return self.caller;
        }
        let header = header_of(record);
        self.lists
            .iter()
            .find(|(key, _)| header.as_ref().is_some_and(|h| selects(key, h)))
            .map_or(self.caller, |(_, list)| list)
    }

    /// Who supplied the key of a record signature that verified: `None` for an
    /// envelope that names no ML-DSA key.
    pub(super) fn source(&self, record: &Value) -> Option<KeySource> {
        let (alg, kid) = header_of(record)?;
        if alg == ALG_EDDSA {
            return None;
        }
        Some(if cosekey::select(&kid, self.caller).is_some() {
            KeySource::Caller
        } else {
            KeySource::Bundle
        })
    }
}

/// The deterministically encoded COSE_Key of an ML-DSA public key, holding
/// exactly kty, alg and pub: the octets its thumbprint is computed over.
fn akp_key(key: &cosekey::Key) -> Vec<u8> {
    // {1: 7, 3: alg, -1: pub}; alg is -49 or -50, pub over 255 octets.
    let mut out = vec![
        0xa3,
        0x01,
        0x07,
        0x03,
        0x38,
        (-1 - key.alg) as u8,
        0x20,
        0x59,
    ];
    out.extend_from_slice(&(key.public.len() as u16).to_be_bytes());
    out.extend_from_slice(&key.public);
    out
}

/// Adds record-keys/v1: each of the caller's ML-DSA keys that a carried
/// record's signature names, once, in the order the records first name them.
/// No block when none is named. Past 16 keys the rest are left out and their
/// kids returned: a reader treats their records as with no block.
pub(super) fn add_record_keys(bundle: &mut Value, keys: &[cosekey::Key]) -> Vec<String> {
    let mut entries: Vec<String> = Vec::new();
    let mut left_out = Vec::new();
    let mut seen = HashSet::new();
    let records = bundle.get("records").and_then(Value::as_array);
    for header in records.into_iter().flatten().filter_map(header_of) {
        let (alg, kid) = header;
        let Some(key) =
            cosekey::select(&kid, keys).filter(|key| key.kty == cosekey::KTY_AKP && key.alg == alg)
        else {
            continue;
        };
        let text = hex::encode(akp_key(key));
        if !seen.insert(text.clone()) {
            continue;
        }
        if entries.len() < MAX_RECORD_KEYS {
            entries.push(text);
        } else {
            left_out.push(hex::encode(&kid));
        }
    }
    if entries.is_empty() {
        return left_out;
    }
    if let Some(bundle) = bundle.as_object_mut() {
        let extensions = bundle
            .entry("extensions")
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(extensions) = extensions.as_object_mut() {
            let block = serde_json::json!({ "cose_keys": entries });
            extensions.insert(RECORD_KEYS_KIND.into(), block);
        }
    }
    left_out
}
