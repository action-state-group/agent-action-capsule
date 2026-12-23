// SPDX-License-Identifier: Apache-2.0
//! `record_payload::verify_record_payload_reply` against
//! `vectors/evidence-request/record-payload.json` and `checkpoint-forms.json`:
//! whole replies, each with its outcome and, when it is invalid, the first
//! step that fails. Go, Python and TypeScript read the same files.

use evidence_request::cll_material::{KeyDecision, LogKeyPolicy};
use evidence_request::envelope::Binding;
use evidence_request::record_payload::{
    verify_record_payload_reply, RecordPayloadAnswer, RecordPayloadCheck, RecordPayloadError,
};
use serde_json::Value;

/// The case's `log_keys` pins.
struct Pins<'a>(&'a [Value]);

impl LogKeyPolicy for Pins<'_> {
    fn resolve(&self, iss: &str, sub: &str, kid: &[u8], _issued_at: &str) -> KeyDecision {
        let kid = hex::encode(kid);
        let listed = self
            .0
            .iter()
            .find(|k| k["iss"] == iss && k["sub"] == sub && k["kid"] == kid.as_str());
        match listed {
            None => KeyDecision::Reject,
            Some(k) => {
                let public = k["public_key"].as_str().unwrap_or(&kid);
                KeyDecision::Accept(hex::decode(public).unwrap())
            }
        }
    }
}

fn octets(message: &Value) -> (Vec<u8>, Binding) {
    let bytes = match message["octets_text"].as_str() {
        Some(text) => text.as_bytes().to_vec(),
        None => hex::decode(message["octets_hex"].as_str().unwrap()).unwrap(),
    };
    match message["media_type"].as_str() {
        Some("application/json") => (bytes, Binding::Json),
        Some("application/cbor") => (bytes, Binding::Cbor),
        other => panic!("media type {other:?}"),
    }
}

fn run(file: &str) {
    let path = format!(
        "{}/../../vectors/evidence-request/{file}",
        env!("CARGO_MANIFEST_DIR")
    );
    let corpus: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let cases = corpus["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    assert_eq!(corpus["count"].as_u64(), Some(cases.len() as u64));
    for case in cases {
        let id = case["id"].as_str().unwrap();
        let inputs = &case["inputs"];
        let (request, binding) = octets(&inputs["request"]);
        let (reply, _) = octets(&inputs["reply"]);
        let responder: [u8; 32] = hex::decode(inputs["responder"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let got = verify_record_payload_reply(
            &RecordPayloadCheck {
                request: &request,
                binding,
                responder: &ed25519_dalek::VerifyingKey::from_bytes(&responder).unwrap(),
                policy: &Pins(inputs["log_keys"].as_array().unwrap()),
                anchor_digest: inputs["anchor"].as_str().unwrap(),
                held_header: inputs.get("held_header"),
            },
            &reply,
        );
        let expect = &case["expect"];
        let step = expect["step"].as_str().unwrap_or_default();
        match (expect["outcome"].as_str().unwrap(), got) {
            ("payload", Ok(RecordPayloadAnswer::Payload(payload))) => {
                assert_eq!(expect["payload_hex"], hex::encode(payload), "{id}");
            }
            ("refusal", Ok(RecordPayloadAnswer::Refusal(reason, _))) => {
                assert_eq!(expect["reason"], reason.token(), "{id}");
            }
            ("invalid", Err(RecordPayloadError::AnchorInclusion(report))) => {
                assert_eq!(
                    expect["anchor_inclusion"],
                    report.status.as_str(),
                    "{id}: {}",
                    report.detail
                );
                assert!(
                    report.detail.starts_with(&format!("{step}:")),
                    "{id}: {}",
                    report.detail
                );
            }
            ("invalid", Err(error)) => {
                assert!(expect.get("anchor_inclusion").is_none(), "{id}: {error}");
                let found = match error {
                    RecordPayloadError::Request => "request",
                    RecordPayloadError::Refusal(_) => "refusal",
                    _ => "envelope",
                };
                assert_eq!(step, found, "{id}: {error}");
            }
            (want, got) => panic!("{id}: want {want}, got {got:?}"),
        }
    }
}

#[test]
fn record_payload_replies() {
    run("record-payload.json");
}

#[test]
fn checkpoint_forms() {
    run("checkpoint-forms.json");
}
