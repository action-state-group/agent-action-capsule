//! Canonicalization and JSON-DIGEST (draft-mih-scitt-agent-action-capsule, §2, §5.1).
//!
//! `JSON-DIGEST := HEX(SHA-256(JCS(v)))` using plain RFC 8785 JCS. Byte-for-byte
//! port of the Go/Python/TS siblings' `canonical` module -- same key-ordering
//! rule (RFC 8785 §3.2.3, UTF-16 code-unit comparison), same float/unsafe-integer
//! rejection in every digest-bearing field.
//!
//! `serde_json`'s `arbitrary_precision` feature is required here: it preserves
//! a number's exact source text (as Go's `json.Number` and Python's raw decimal
//! string do), so float-vs-integer and magnitude detection read the literal
//! digits rather than a lossy `f64` round-trip.

use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};
use std::fmt;

/// IEEE-754 double `Number.MAX_SAFE_INTEGER` = 2^53 - 1.
pub const MAX_SAFE_INTEGER: i64 = (1i64 << 53) - 1;

/// Selects plain RFC 8785 JCS for new Capsule IDs.
pub const CANONICALIZATION_JCS: &str = "jcs";

/// Producer-envelope bookkeeping fields that are NEVER part of any capsule_id
/// preimage, under any format (mirrors Go's `LocalOnlyFields`).
pub fn is_local_only_field(key: &str) -> bool {
    key == "signature" || key == "key_id"
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanonicalError {
    /// A float, at this JSON path from the serialized value (`$.a.b[0]`).
    Float(String),
    /// An integer outside ±`MAX_SAFE_INTEGER`, at this path.
    UnsafeInt(String),
    UnsupportedType,
    NotFormat4,
    CanonicalizationIdMissing,
    CanonicalizationIdNotString,
    UnsupportedCanonicalizationId(String),
    /// The Capsule declares a `digest_alg`; this crate implements none.
    UnsupportedDigestAlg(String),
    /// The value nests arrays and objects more than 128 levels deep, the
    /// limit every implementation shares (`vectors/json-nesting/`).
    TooDeep,
}

impl CanonicalError {
    /// Puts one step of the way to the refused number in front of the path a
    /// number error carries, as the error returns up through the value.
    fn under(self, step: &str) -> Self {
        match self {
            CanonicalError::Float(path) => CanonicalError::Float(format!("{step}{path}")),
            CanonicalError::UnsafeInt(path) => CanonicalError::UnsafeInt(format!("{step}{path}")),
            other => other,
        }
    }
}

impl fmt::Display for CanonicalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CanonicalError::Float(path) => write!(
                f,
                "float at {path}: §5.1 forbids floating-point values in digest-bearing fields"
            ),
            CanonicalError::UnsafeInt(path) => write!(
                f,
                "unsafe integer at {path}: outside ±{MAX_SAFE_INTEGER} (§5.1)"
            ),
            CanonicalError::UnsupportedType => write!(f, "unsupported type in JCS serialization"),
            CanonicalError::NotFormat4 => write!(f, "format_version must be \"4\""),
            CanonicalError::CanonicalizationIdMissing => {
                write!(f, "canonicalization_id is required")
            }
            CanonicalError::CanonicalizationIdNotString => {
                write!(f, "canonicalization_id must be a string")
            }
            CanonicalError::UnsupportedCanonicalizationId(id) => {
                write!(f, "unsupported canonicalization_id {id:?}")
            }
            CanonicalError::UnsupportedDigestAlg(alg) => {
                write!(f, "unsupported digest_alg {alg}")
            }
            CanonicalError::TooDeep => write!(
                f,
                "value is nested more than {} levels deep",
                crate::json::MAX_DEPTH
            ),
        }
    }
}

/// True if the JSON number's source text denotes a floating-point value
/// (contains `.`, `e`, or `E`) -- mirrors Go's `IsFloat(json.Number)`.
pub fn is_float(n: &Number) -> bool {
    let s = n.to_string();
    s.contains(['.', 'e', 'E'])
}

/// True if the integer's magnitude exceeds `MAX_SAFE_INTEGER`.
/// Precondition: `!is_float(n)`.
pub fn is_unsafe_int(n: &Number) -> bool {
    let s = n.to_string();
    let digits = s.strip_prefix('-').unwrap_or(&s);
    // 9007199254740991 is 16 digits; anything longer is definitely unsafe.
    match digits.len().cmp(&16) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => digits > "9007199254740991",
    }
}

/// RFC 8785 §3.2.3 key-ordering comparison: object members sorted by the
/// UTF-16 code-unit sequence of the member name.
fn compare_utf16(a: &str, b: &str) -> std::cmp::Ordering {
    let au: Vec<u16> = a.encode_utf16().collect();
    let bu: Vec<u16> = b.encode_utf16().collect();
    au.cmp(&bu)
}

fn sorted_keys(m: &Map<String, Value>) -> Vec<&String> {
    let mut keys: Vec<&String> = m.keys().collect();
    keys.sort_by(|a, b| compare_utf16(a, b));
    keys
}

/// RFC 8785 §3.2.2.2 string encoding.
fn jcs_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// A control character, or U+2028 or U+2029, which also end a line.
fn breaks_line(c: char) -> bool {
    c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')
}

/// A member name as one step of an error's path: `.name`, or, for a name that
/// would read as something else (empty, or holding a path character or a
/// control character), a quoted and escaped `["..."]`, so that the path names
/// one field and the message stays on one line.
fn key_step(key: &str) -> String {
    let plain = !key.is_empty()
        && !key
            .chars()
            .any(|c| breaks_line(c) || matches!(c, '.' | '[' | ']' | '"' | '\\'));
    if plain {
        return format!(".{key}");
    }
    let mut quoted = String::new();
    jcs_string(key, &mut quoted);
    let mut step = String::from("[");
    for c in quoted.chars() {
        // jcs_string escapes below U+0020 only.
        if breaks_line(c) {
            step.push_str(&format!("\\u{:04x}", u32::from(c)));
        } else {
            step.push(c);
        }
    }
    step.push(']');
    step
}

fn jcs_value(v: &Value, out: &mut String) -> Result<(), CanonicalError> {
    match v {
        Value::Null => {
            out.push_str("null");
            Ok(())
        }
        Value::Bool(b) => {
            out.push_str(if *b { "true" } else { "false" });
            Ok(())
        }
        Value::String(s) => {
            jcs_string(s, out);
            Ok(())
        }
        Value::Number(n) => {
            if is_float(n) {
                return Err(CanonicalError::Float(String::new()));
            }
            if is_unsafe_int(n) {
                return Err(CanonicalError::UnsafeInt(String::new()));
            }
            let text = n.to_string();
            // RFC 8785 serializes negative zero as "0" (ECMAScript
            // Number::toString), as go/canonical does.
            out.push_str(if text == "-0" { "0" } else { &text });
            Ok(())
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                jcs_value(item, out).map_err(|e| e.under(&format!("[{i}]")))?;
            }
            out.push(']');
            Ok(())
        }
        Value::Object(map) => {
            out.push('{');
            for (i, key) in sorted_keys(map).into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                jcs_string(key, out);
                out.push(':');
                jcs_value(&map[key], out).map_err(|e| e.under(&key_step(key)))?;
            }
            out.push('}');
            Ok(())
        }
    }
}

/// Returns the RFC 8785 JCS serialization of `v` as UTF-8 bytes (no
/// Unicode normalization is performed, matching the Go/Python/TS siblings).
/// A value nested more than 128 levels deep is [`CanonicalError::TooDeep`],
/// checked iteratively before the recursive serialization.
pub fn jcs(v: &Value) -> Result<Vec<u8>, CanonicalError> {
    if crate::json::exceeds_max_depth(v) {
        return Err(CanonicalError::TooDeep);
    }
    let mut out = String::new();
    jcs_value(v, &mut out).map_err(|e| e.under("$"))?;
    Ok(out.into_bytes())
}

/// `JSON-DIGEST` (§2): lowercase-hex SHA-256 of plain RFC 8785 JCS.
pub fn json_digest(v: &Value) -> Result<String, CanonicalError> {
    let bytes = jcs(v)?;
    let hash = Sha256::digest(&bytes);
    Ok(hex::encode(hash))
}

/// Absent-field normalization: removes object members whose value is null, an
/// empty array or an empty object, bottom-up, so an object emptied by the
/// removal is itself removed by its parent. Array elements are kept. It is no
/// longer part of any Capsule ID (the withdrawn `jcs-n` is not computed) and
/// format-4 `jcs` does not normalize (Python `normalize`).
pub fn normalize(v: &Value) -> Value {
    match v {
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (key, value) in map {
                let normalized = normalize(value);
                let empty = match &normalized {
                    Value::Null => true,
                    Value::Array(items) => items.is_empty(),
                    Value::Object(members) => members.is_empty(),
                    _ => false,
                };
                if !empty {
                    out.insert(key.clone(), normalized);
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(normalize).collect()),
        other => other.clone(),
    }
}

/// Recomputes a format-4 Capsule ID with plain RFC 8785 JCS. Excludes
/// `capsule_id` and the local-only producer-envelope fields; `chain`,
/// `references`, and `canonicalization_id` all participate in the preimage. A
/// Capsule that declares a `digest_alg` is refused: this crate implements none.
pub fn compute_capsule_id(capsule: &Map<String, Value>) -> Result<String, CanonicalError> {
    match capsule.get("format_version") {
        Some(Value::String(v)) if v == "4" => {}
        _ => return Err(CanonicalError::NotFormat4),
    }
    let algorithm = match capsule.get("canonicalization_id") {
        None => return Err(CanonicalError::CanonicalizationIdMissing),
        Some(Value::String(s)) => s,
        Some(_) => return Err(CanonicalError::CanonicalizationIdNotString),
    };
    if algorithm != CANONICALIZATION_JCS {
        return Err(CanonicalError::UnsupportedCanonicalizationId(
            algorithm.clone(),
        ));
    }
    if let Some(declared) = capsule.get("digest_alg") {
        return Err(CanonicalError::UnsupportedDigestAlg(declared.to_string()));
    }
    let mut canonical = Map::with_capacity(capsule.len());
    for (k, v) in capsule {
        if k == "capsule_id" || is_local_only_field(k) {
            continue;
        }
        canonical.insert(k.clone(), v.clone());
    }
    json_digest(&Value::Object(canonical))
}

/// Every JSON path (dotted for objects, `[i]` for arrays) at which a
/// floating-point number appears in `v`, object members in byte order of
/// their keys (the Go and Python walk order). `path` prefixes every result.
pub fn float_paths(v: &Value, path: &str) -> Vec<String> {
    walk_paths(v, path, is_float, usize::MAX, usize::MAX)
}

/// Every JSON path at which an integer exceeds ±`MAX_SAFE_INTEGER`.
pub fn unsafe_int_paths(v: &Value, path: &str) -> Vec<String> {
    walk_paths(v, path, is_unsafe_only, usize::MAX, usize::MAX)
}

/// The first `limit` paths [`float_paths`] would return, in its order, each
/// cut to `max_chars` characters followed by `...`.
pub(crate) fn float_paths_limited(v: &Value, limit: usize, max_chars: usize) -> Vec<String> {
    walk_paths(v, "", is_float, limit, max_chars)
}

/// The first `limit` paths [`unsafe_int_paths`] would return, in its order,
/// each cut as [`float_paths_limited`] cuts them.
pub(crate) fn unsafe_int_paths_limited(v: &Value, limit: usize, max_chars: usize) -> Vec<String> {
    walk_paths(v, "", is_unsafe_only, limit, max_chars)
}

fn is_unsafe_only(n: &Number) -> bool {
    !is_float(n) && is_unsafe_int(n)
}

/// How one open array or object was reached from its parent.
enum Step<'a> {
    Root,
    Key(&'a str),
    Index(usize),
}

/// One open array or object of the walk: how it was reached, and its
/// remaining children.
struct Frame<'a> {
    step: Step<'a>,
    children: Children<'a>,
}

enum Children<'a> {
    Object(std::vec::IntoIter<(&'a String, &'a Value)>),
    Array(std::iter::Enumerate<std::slice::Iter<'a, Value>>),
}

/// Depth-first, without recursion: memory grows with nesting depth, not with
/// the input's size. A path is written only for a number that matches, and
/// the walk stops after `limit` of them, each cut to `max_chars` characters,
/// so the work is linear in the input plus the paths returned.
fn walk_paths(
    root: &Value,
    root_path: &str,
    matches: impl Fn(&Number) -> bool,
    limit: usize,
    max_chars: usize,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack: Vec<Frame<'_>> = Vec::new();
    if limit == 0 {
        return out;
    }
    if let Some(children) = children_of(root) {
        stack.push(Frame {
            step: Step::Root,
            children,
        });
    } else if matches!(root, Value::Number(n) if matches(n)) {
        out.push(join(root_path, &stack, None, max_chars));
        return out;
    }
    while let Some(frame) = stack.last_mut() {
        let (child, step) = match &mut frame.children {
            Children::Object(members) => match members.next() {
                Some((key, child)) => (child, Step::Key(key.as_str())),
                None => {
                    stack.pop();
                    continue;
                }
            },
            Children::Array(items) => match items.next() {
                Some((i, child)) => (child, Step::Index(i)),
                None => {
                    stack.pop();
                    continue;
                }
            },
        };
        if let Some(children) = children_of(child) {
            stack.push(Frame { step, children });
        } else if matches!(child, Value::Number(n) if matches(n)) {
            out.push(join(root_path, &stack, Some(&step), max_chars));
            if out.len() >= limit {
                break;
            }
        }
    }
    out
}

fn children_of(v: &Value) -> Option<Children<'_>> {
    match v {
        Value::Object(map) => {
            let mut members: Vec<(&String, &Value)> = map.iter().collect();
            members.sort_by(|a, b| a.0.cmp(b.0));
            Some(Children::Object(members.into_iter()))
        }
        Value::Array(items) => Some(Children::Array(items.iter().enumerate())),
        _ => None,
    }
}

/// The path of a matching number: `root_path`, then each open frame's step
/// below the root, then `last` (the number's own step, `None` for the root).
/// Past `max_chars` characters the rest is dropped and `...` marks the cut.
fn join(root_path: &str, stack: &[Frame<'_>], last: Option<&Step<'_>>, max_chars: usize) -> String {
    let mut path = Clipped::new(max_chars);
    path.push(root_path);
    let steps = stack.iter().map(|f| &f.step).chain(last);
    for step in steps {
        if path.full {
            break;
        }
        match step {
            Step::Root => {}
            Step::Key(key) => {
                if !path.text.is_empty() {
                    path.push(".");
                }
                path.push(key);
            }
            Step::Index(i) => path.push(&format!("[{i}]")),
        }
    }
    if path.text.is_empty() && !path.full {
        return "<root>".to_string();
    }
    if path.full {
        path.text.push_str("...");
    }
    path.text
}

/// A string that keeps at most `room` characters of what is pushed onto it.
struct Clipped {
    text: String,
    room: usize,
    full: bool,
}

impl Clipped {
    fn new(room: usize) -> Self {
        Clipped {
            text: String::new(),
            room,
            full: false,
        }
    }

    fn push(&mut self, s: &str) {
        if self.full {
            return;
        }
        match s.char_indices().nth(self.room) {
            Some((cut, _)) => {
                self.text.push_str(&s[..cut]);
                self.room = 0;
                self.full = true;
            }
            None => {
                self.room -= s.chars().count();
                self.text.push_str(s);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_refused_number_names_its_path() {
        let err = jcs(&json!({"a": {"b": [1, 2.5]}})).unwrap_err();
        assert_eq!(err, CanonicalError::Float("$.a.b[1]".into()));
        assert!(err.to_string().starts_with("float at $.a.b[1]: "), "{err}");
        let err = json_digest(&json!([{"n": 9007199254740993u64}])).unwrap_err();
        assert_eq!(err, CanonicalError::UnsafeInt("$[0].n".into()));
        // A name that would read as another path, or break the line, is quoted.
        for (key, path) in [
            ("a.b", r#"$["a.b"]"#),
            ("a[0]", r#"$["a[0]"]"#),
            ("", r#"$[""]"#),
            ("a\u{2028}b\u{2029}", r#"$["a\u2028b\u2029"]"#),
            ("a\nb\u{1b}\u{9b}", r#"$["a\nb\u001b\u009b"]"#),
        ] {
            let err = jcs(&json!({ key: 1.5 })).unwrap_err();
            assert_eq!(err, CanonicalError::Float(path.into()));
        }
        let err = jcs(&json!(1.5)).unwrap_err();
        assert_eq!(err, CanonicalError::Float("$".into()));
    }

    #[test]
    fn normalize_removes_absent_members_bottom_up() {
        let raw = json!({
            "a": null, "b": [], "c": {}, "d": {"e": null, "f": {"g": []}},
            "h": [null, {}, []], "i": 0, "j": "", "k": false,
        });
        assert_eq!(
            normalize(&raw),
            json!({"h": [null, {}, []], "i": 0, "j": "", "k": false})
        );
        assert_eq!(normalize(&json!(null)), json!(null));
    }

    /// RFC 8785 §3.2.3: key ordering compares UTF-16 CODE UNIT sequences, not
    /// Unicode scalar values. An astral character (U+10000, encoded as the
    /// surrogate pair 0xD800 0xDC00) must sort BEFORE a BMP character at
    /// U+FFFF, even though U+10000 > U+FFFF as a scalar value -- a naive
    /// `str`/`char` comparison in Rust would get this backwards.
    #[test]
    fn jcs_key_order_uses_utf16_code_units_not_scalar_values() {
        let v = json!({ "\u{ffff}": 1, "\u{10000}": 2 });
        let out = String::from_utf8(jcs(&v).expect("no floats/unsafe ints")).expect("utf8");
        let astral_pos = out.find("\u{10000}").expect("astral key present");
        let bmp_pos = out.find("\u{ffff}").expect("bmp key present");
        assert!(
            astral_pos < bmp_pos,
            "expected {out:?} to order the astral key first"
        );
    }

    #[test]
    fn negative_zero_serializes_as_zero() {
        let v: Value = serde_json::from_str(r#"{"a":-0}"#).expect("json");
        assert_eq!(jcs(&v).expect("jcs"), br#"{"a":0}"#);
    }

    #[test]
    fn number_paths_walk_keys_in_byte_order() {
        let v: Value =
            serde_json::from_str(r#"{"b":[1.5,{"\uffff":1,"\ud800\udc00":2.5}],"a":1e2}"#)
                .expect("json");
        assert_eq!(float_paths(&v, ""), ["a", "b[0]", "b[1].\u{10000}"]);
        assert_eq!(float_paths(&Value::from(1.5), ""), ["<root>"]);
        let big: Value =
            serde_json::from_str("[9007199254740992,-9007199254740991]").expect("json");
        assert_eq!(unsafe_int_paths(&big, ""), ["[0]"]);
    }

    #[test]
    fn limited_paths_stop_at_the_limit_and_clip_each_path() {
        let v: Value = serde_json::from_str(r#"{"b":[1.5,2.5,3.5],"a":{"xyz":0.5}}"#).unwrap();
        assert_eq!(
            float_paths(&v, "pre"),
            ["pre.a.xyz", "pre.b[0]", "pre.b[1]", "pre.b[2]"]
        );
        assert_eq!(float_paths_limited(&v, 2, usize::MAX), ["a.xyz", "b[0]"]);
        assert_eq!(
            float_paths_limited(&v, 9, 3),
            ["a.x...", "b[0...", "b[1...", "b[2..."]
        );
        assert_eq!(float_paths_limited(&v, 0, 9), Vec::<String>::new());
        assert_eq!(float_paths_limited(&Value::from(1.5), 9, 2), ["<root>"]);
        assert_eq!(float_paths_limited(&v, 1, 0), ["..."]);
        // Characters, not bytes: a cut never splits one.
        let wide: Value = serde_json::from_str("{\"é\u{10000}x\": 1.5}").unwrap();
        assert_eq!(float_paths_limited(&wide, 1, 2), ["é\u{10000}..."]);
        assert_eq!(float_paths_limited(&wide, 1, 3), ["é\u{10000}x"]);
        let big: Value =
            serde_json::from_str(r#"[9007199254740992, 1.5, 9007199254740993]"#).unwrap();
        assert_eq!(unsafe_int_paths_limited(&big, 1, 9), ["[0]"]);
    }

    #[test]
    fn is_unsafe_int_boundary() {
        assert!(!is_unsafe_int(&Number::from(9007199254740991i64)));
        assert!(is_unsafe_int(&Number::from(9007199254740992i64)));
        assert!(!is_unsafe_int(&Number::from(-9007199254740991i64)));
    }
}
