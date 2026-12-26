// SPDX-License-Identifier: Apache-2.0

//! A request whose `profile` is the empty string names an identifier no
//! responder implements (profile §3.3 step 4), so its refusal may be signed
//! over either signing input; one that names no profile has only the three A7
//! members (§6.3).

use ed25519_dalek::{Signer, SigningKey};
use evidence_request::envelope::PROFILE;
use evidence_request::refusal::{
    check_cbor_for_asked, check_cbor_for_profile, check_for_asked, check_for_profile,
    verify_for_asked, verify_for_asked_cbor, verify_for_profile, verify_for_profile_cbor,
    VerifyError,
};
use serde_json::{json, Value};

const REQUEST: &str = "4d294cd7ca5cb0c0c4a03898d3d727d5af1c1ffb779416f87e8dafb7c0f6bea9";
const POLICY: &str = "da7f35d32e7da4966bbad6f841134c153c38811d7da656a5374159a29c7cd8f7";

/// A refusal carrying `policy`, signed over the A7 members and `signed`.
fn refusal(key: &SigningKey, policy: Option<&str>, signed: Option<&str>) -> Value {
    let mut body = json!({
        "issued_at": "2026-10-12T00:00:45Z",
        "reason": "request_malformed",
        "request_digest": REQUEST,
    });
    if let Some(p) = signed {
        body["policy_digest"] = json!(p);
    }
    let sig = key.sign(evidence_request::jcs::to_string(&body).unwrap().as_bytes());
    let mut out = body;
    out.as_object_mut().unwrap().remove("policy_digest");
    if let Some(p) = policy {
        out["policy_digest"] = json!(p);
    }
    out["key_id"] = json!(hex::encode(key.verifying_key().to_bytes()));
    out["sig"] = json!(hex::encode(sig.to_bytes()));
    out
}

fn cbor(object: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(object, &mut out).unwrap();
    out
}

#[test]
fn an_empty_profile_is_not_no_profile() {
    let key = SigningKey::from_bytes(&[7; 32]);
    let responder = key.verifying_key();
    // For each refusal: whether it holds for no profile, "" and PROFILE.
    for (name, object, none, empty, named) in [
        (
            "three members signed",
            refusal(&key, None, None),
            true,
            true,
            true,
        ),
        (
            "policy_digest signed",
            refusal(&key, Some(POLICY), Some(POLICY)),
            false,
            true,
            true,
        ),
        (
            "policy_digest added after signing",
            refusal(&key, Some(POLICY), None),
            true,
            true,
            false,
        ),
        (
            "policy_digest signed and not a digest",
            refusal(&key, Some("not a digest"), Some("not a digest")),
            false,
            false,
            false,
        ),
    ] {
        let frame = cbor(&object);
        for (asked, want) in [(None, none), (Some(""), empty), (Some(PROFILE), named)] {
            assert_eq!(
                check_for_asked(&object, asked).conformant,
                want,
                "{name}: {asked:?}"
            );
            assert_eq!(
                check_cbor_for_asked(&frame, asked).conformant,
                want,
                "{name}: {asked:?}, CBOR"
            );
            assert_eq!(
                verify_for_asked(&object, asked, &responder, REQUEST).is_ok(),
                want,
                "{name}: {asked:?}"
            );
            assert_eq!(
                verify_for_asked_cbor(&frame, asked, &responder, REQUEST).is_ok(),
                want,
                "{name}: {asked:?}, CBOR"
            );
        }
        // The string helpers keep reading "" as no profile.
        assert_eq!(
            check_for_profile(&object, "").conformant,
            none,
            "{name}: string"
        );
        assert_eq!(
            check_cbor_for_profile(&frame, "").conformant,
            none,
            "{name}: string, CBOR"
        );
        assert_eq!(
            verify_for_profile(&object, "", &responder, REQUEST).is_ok(),
            none,
            "{name}: string"
        );
        assert_eq!(
            verify_for_profile_cbor(&frame, "", &responder, REQUEST).is_ok(),
            none,
            "{name}: string, CBOR"
        );
    }

    let signed = refusal(&key, Some(POLICY), Some(POLICY));
    let other = SigningKey::from_bytes(&[8; 32]).verifying_key();
    assert_eq!(
        verify_for_asked(&signed, Some(""), &other, REQUEST),
        Err(VerifyError::WrongKey)
    );
    assert_eq!(
        verify_for_asked(&signed, Some(""), &responder, POLICY),
        Err(VerifyError::WrongRequest)
    );
}
