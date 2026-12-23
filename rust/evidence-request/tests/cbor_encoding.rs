//! `request::encode_cbor` against the request vectors, and `witness_receipts`
//! carried beside a reply (#1095).

use ed25519_dalek::SigningKey;
use evidence_request::digest::request_digest;
use evidence_request::envelope::{
    parse_reply, sign, witness_receipts, Anchor, Binding, Envelope, EnvelopeParts, Reply,
    ReplyError, WITNESS_RECEIPTS,
};
use evidence_request::request::{encode_cbor, parse_cbor, parse_json, RequestError};
use serde_json::{json, Value};

fn vectors(path: &str) -> Vec<Value> {
    let path = format!("{}/../../vectors/{path}", env!("CARGO_MANIFEST_DIR"));
    let doc: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    doc["cases"].as_array().unwrap().clone()
}

/// A deterministic vector's octets as the JSON-model map they hold.
fn model(octets: &[u8]) -> Value {
    ciborium::from_reader(octets).unwrap()
}

/// Every accepted CBOR request of the vectors is the encoder's own output, so
/// its request digest is the vector's.
#[test]
fn accepted_cbor_vectors_are_reproduced_byte_for_byte() {
    let mut reproduced = 0;
    for path in [
        "cbor-request-model/cases.json",
        "evidence-request/digest.json",
        "evidence-request/request.json",
    ] {
        for case in vectors(path) {
            let hex_octets = case["cbor_hex"]
                .as_str()
                .or_else(|| case["request_cbor_hex"].as_str());
            let Some(octets) = hex_octets.map(|h| hex::decode(h).unwrap()) else {
                continue;
            };
            let Ok(request) = parse_cbor(&octets) else {
                continue;
            };
            let written = encode_cbor(&model(&octets)).unwrap();
            assert_eq!(written, octets, "{}", case["id"]);
            assert_eq!(parse_cbor(&written).unwrap(), request);
            if let Some(want) = case["expect"]["request_digest"].as_str() {
                assert_eq!(request_digest(&written), want, "{}", case["id"]);
            }
            reproduced += 1;
        }
    }
    assert!(reproduced > 5, "only {reproduced} CBOR vectors");
}

/// Each JSON request of the vectors, written in CBOR, reads as the same
/// request; a refused one is refused for the same reason.
#[test]
fn json_vectors_read_the_same_after_encoding() {
    let (mut accepted, mut refused) = (0, 0);
    for path in [
        "evidence-request/digest.json",
        "evidence-request/request.json",
    ] {
        for case in vectors(path) {
            let Some(text) = case["request_json"].as_str() else {
                continue;
            };
            // Bytes that are not one JSON value have no map to encode.
            let Ok(map) = serde_json::from_str::<Value>(text) else {
                continue;
            };
            match parse_json(text.as_bytes()) {
                Ok(request) => {
                    let written = encode_cbor(&map).unwrap();
                    assert_eq!(parse_cbor(&written).unwrap(), request, "{}", case["id"]);
                    accepted += 1;
                }
                Err(error) => {
                    // serde_json keeps one of two duplicate members, so
                    // the map no longer holds what was refused.
                    if case["id"].as_str().unwrap().contains("duplicate") {
                        continue;
                    }
                    let written = encode_cbor(&map).expect_err(case["id"].as_str().unwrap());
                    assert_eq!(written.reason(), error.reason(), "{}", case["id"]);
                    refused += 1;
                }
            }
        }
    }
    assert!(accepted > 5 && refused > 3, "{accepted}/{refused}");
}

fn request() -> Value {
    json!({
        "profile": "evidence-interop/2",
        "subject": {"range": [0, 9_007_199_254_740_991u64]},
        "coverage": {"min_freshness": 24},
        "nonce": "n",
    })
}

#[test]
fn keys_are_ordered_by_encoding_and_ignored_members_are_kept() {
    let mut map = request();
    map["aa"] = json!({"b": true, "a": [null, false]});
    map["z".repeat(24)] = json!(256);
    let written = encode_cbor(&map).unwrap();
    parse_cbor(&written).unwrap();
    assert_eq!(model(&written), map);
    assert_eq!(&written[1..4], b"\x62aa");
}

#[test]
fn a_map_the_reader_refuses_is_not_written() {
    let mut deep = json!(null);
    for _ in 0..128 {
        deep = json!([deep]);
    }
    for value in [json!(-1), json!(1.5), json!(1u64 << 53), deep] {
        let mut map = request();
        map["x"] = value;
        assert!(matches!(encode_cbor(&map), Err(RequestError::Malformed(_))));
    }
    assert!(encode_cbor(&json!([1])).is_err());
    let mut both = request();
    both["coverage"]["expected_pin"] = json!("ab".repeat(32));
    assert_eq!(encode_cbor(&both), Err(RequestError::CoverageUnsatisfiable));
}

fn envelope() -> (Envelope, SigningKey, Vec<u8>) {
    let key = SigningKey::from_bytes(&[7; 32]);
    let sent = encode_cbor(&request()).unwrap();
    let parts = EnvelopeParts {
        subject: parse_cbor(&sent).unwrap().subject,
        derivation: None,
        anchor: Anchor {
            digest: "ab".repeat(32),
            freshness: None,
        },
        artifact: b"artifact".to_vec(),
        verification: vec![("k".into(), b"item".to_vec())],
        issued_at: "2026-10-15T00:00:00Z".into(),
    };
    (sign(&sent, parts, &key).unwrap(), key, sent)
}

fn receipts() -> Vec<Value> {
    vec![json!({
        "checkpoint": "cd".repeat(32),
        "witness": {"ts_url": "https://w.example", "leaf_index": 3, "tree_size": 4, "is_stub": true},
    })]
}

#[test]
fn a_reply_carries_and_yields_receipts_without_changing_what_is_signed() {
    let (env, key, sent) = envelope();
    for binding in [Binding::Cbor, Binding::Json] {
        let bare = env.encode(binding);
        let carried = env
            .encode_with_witness_receipts(binding, &receipts())
            .unwrap();
        assert_ne!(carried, bare);
        assert_eq!(witness_receipts(&carried, binding).unwrap(), receipts());
        assert!(witness_receipts(&bare, binding).unwrap().is_empty());
        let Ok(Reply::Envelope(read)) = parse_reply(&carried, binding) else {
            panic!("not an envelope");
        };
        assert_eq!(*read, env);
        read.verify_for(&key.verifying_key(), &sent).unwrap();
        assert_eq!(
            env.encode_with_witness_receipts(binding, &[]).unwrap(),
            bare
        );
    }
}

#[test]
fn receipts_outside_the_data_model_are_not_written() {
    let (env, ..) = envelope();
    let mut deepest = json!(null);
    for _ in 0..126 {
        deepest = json!([deepest]);
    }
    for binding in [Binding::Cbor, Binding::Json] {
        let carried = env
            .encode_with_witness_receipts(binding, std::slice::from_ref(&deepest))
            .unwrap();
        assert_eq!(witness_receipts(&carried, binding).unwrap().len(), 1);
        for bad in [
            json!(-1),
            json!(1.5),
            json!(1u64 << 53),
            json!([deepest.clone()]),
        ] {
            assert_eq!(
                env.encode_with_witness_receipts(binding, &[bad]),
                Err(ReplyError::Member(WITNESS_RECEIPTS))
            );
        }
    }
}

/// A `witness_receipts` this crate cannot yield does not spoil the envelope.
#[test]
fn a_malformed_member_is_an_error_only_when_asked_for() {
    let (env, key, sent) = envelope();
    for bad in [
        ciborium::Value::Text("x".into()),
        ciborium::Value::Array(vec![ciborium::Value::Bytes(vec![1])]),
    ] {
        let mut map: ciborium::Value =
            ciborium::from_reader(env.encode(Binding::Cbor).as_slice()).unwrap();
        let ciborium::Value::Map(entries) = &mut map else {
            panic!("not a map");
        };
        entries.push((ciborium::Value::Text(WITNESS_RECEIPTS.into()), bad));
        entries.sort_by_key(|(k, _)| {
            let k = k.as_text().unwrap().to_string();
            (k.len(), k)
        });
        let mut octets = Vec::new();
        ciborium::into_writer(&map, &mut octets).unwrap();
        assert_eq!(
            witness_receipts(&octets, Binding::Cbor),
            Err(ReplyError::Member(WITNESS_RECEIPTS))
        );
        let Ok(Reply::Envelope(read)) = parse_reply(&octets, Binding::Cbor) else {
            panic!("not an envelope");
        };
        read.verify_for(&key.verifying_key(), &sent).unwrap();
    }
}
