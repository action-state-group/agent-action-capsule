//! The requester's check of a whole `record_payload/1` reply (ER -05 "The
//! Record Payload"; interop profile §6.2.3). Feature `cll`.
//!
//! `record_payload/1` asks for the payload a record's header commits by
//! digest. [`verify_record_payload_reply`] checks the reply from the request
//! as sent and what the requester pinned: the envelope first, then the
//! checkpoint, the record's inclusion under it, the record's one header, and
//! the payload that header commits. Go's `VerifyRecordPayloadReply` and
//! Python's `verify_record_payload_reply` make the same checks.

use crate::cll_material::{check_with_held_header, header_text, LogKeyPolicy, Report, Status};
use crate::digest::request_digest;
use crate::envelope::{
    is_profile_time, parse_reply, Binding, EnvelopeError, Reply, ReplyError, PROFILE,
};
use crate::refusal::{verify_for_profile, VerifyError};
use crate::registry::{Reason, DERIVATION_RECORD_PAYLOAD};
use crate::request::{Coverage, Derivation, Request, Subject};
use ed25519_dalek::VerifyingKey;
use serde_json::Value;

/// What a requester holds when a reply arrives, each value obtained
/// independently of the reply.
#[derive(Clone, Copy)]
pub struct RecordPayloadCheck<'a> {
    /// The request's octets exactly as sent.
    pub request: &'a [u8],
    /// The binding of both messages.
    pub binding: Binding,
    /// The responder's key as pinned.
    pub responder: &'a VerifyingKey,
    /// The checkpoint keys accepted.
    pub policy: &'a dyn LogKeyPolicy,
    /// The checkpoint digest the request pinned.
    pub anchor_digest: &'a str,
    /// The record's header, when the requester holds it independently, for
    /// example from a page it verified.
    pub held_header: Option<&'a Value>,
}

/// A verified answer.
#[derive(Clone, Debug, PartialEq)]
pub enum RecordPayloadAnswer {
    /// The payload the record commits, possibly of zero octets.
    Payload(Vec<u8>),
    /// The responder's signed refusal, and its reason.
    Refusal(Reason, Value),
}

/// Why a reply is not accepted. A reply that fails a check is never a
/// refusal.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RecordPayloadError {
    #[error("the request does not ask record_payload/1 of a record under evidence-interop/3, pinning that anchor")]
    Request,
    #[error("the held header is not a JSON object")]
    HeldHeader,
    #[error("the reply is unreadable: {0}")]
    Reply(#[from] ReplyError),
    #[error("the refusal is not the responder's conforming answer to this request: {0}")]
    Refusal(#[from] VerifyError),
    #[error("the envelope does not verify: {0}")]
    Envelope(#[from] EnvelopeError),
    #[error("{0}")]
    Answer(&'static str),
    #[error("anchor_inclusion is {}: {}", .0.status.as_str(), .0.detail)]
    AnchorInclusion(Report),
}

/// The request's `profile` member, when it is text.
fn profile_of(octets: &[u8], binding: Binding) -> Option<String> {
    match binding {
        Binding::Json => crate::strict_json::decode_json_numbers(octets)?
            .get("profile")?
            .as_str()
            .map(str::to_string),
        Binding::Cbor => {
            let value = crate::det_cbor::decode_value(&mut &octets[..])?;
            value.as_map()?.iter().find_map(|(k, v)| {
                (k.as_text() == Some("profile"))
                    .then(|| v.as_text().map(str::to_string))
                    .flatten()
            })
        }
    }
}

/// Check a whole `record_payload/1` reply as the requester. `Ok` is the
/// payload the record commits, or the responder's signed refusal.
pub fn verify_record_payload_reply(
    check: &RecordPayloadCheck<'_>,
    reply: &[u8],
) -> Result<RecordPayloadAnswer, RecordPayloadError> {
    let parsed: Request = match check.binding {
        Binding::Json => crate::request::parse_json(check.request),
        Binding::Cbor => crate::request::parse_cbor(check.request),
    }
    .map_err(|_| RecordPayloadError::Request)?;
    let asked = Derivation::Token(DERIVATION_RECORD_PAYLOAD.into());
    let pinned =
        matches!(&parsed.coverage, Coverage::ExpectedPin(pin) if pin == check.anchor_digest);
    if !pinned
        || !matches!(parsed.subject, Subject::Record(_))
        || parsed.derivation.as_ref() != Some(&asked)
        || profile_of(check.request, check.binding).as_deref() != Some(PROFILE)
    {
        return Err(RecordPayloadError::Request);
    }
    let held = check
        .held_header
        .map(|h| header_text(h).ok_or(RecordPayloadError::HeldHeader))
        .transpose()?;
    let reply = parse_reply(reply, check.binding).map_err(|error| match error {
        ReplyError::RefusalMember => VerifyError::NotConformant.into(),
        other => RecordPayloadError::from(other),
    })?;
    let envelope = match reply {
        Reply::Envelope(envelope) => envelope,
        Reply::Refusal(object) => {
            let digest = request_digest(check.request);
            let reason = verify_for_profile(&object, PROFILE, check.responder, &digest)?;
            let issued_at = object.get("issued_at").and_then(Value::as_str);
            if !issued_at.is_some_and(is_profile_time) {
                return Err(VerifyError::NotConformant.into());
            }
            return Ok(RecordPayloadAnswer::Refusal(reason, object));
        }
    };
    envelope.verify_for(check.responder, check.request)?;
    if !is_profile_time(&envelope.issued_at) {
        return Err(RecordPayloadError::Answer(
            "issued_at is not in the profile's time form",
        ));
    }
    if envelope.subject != parsed.subject || envelope.derivation != parsed.derivation {
        return Err(RecordPayloadError::Answer(
            "the envelope answers another subject or derivation",
        ));
    }
    if envelope.anchor.digest != check.anchor_digest {
        return Err(RecordPayloadError::Answer(
            "the envelope's anchor is not the checkpoint pinned",
        ));
    }
    let report = check_with_held_header(&envelope, check.policy, held.as_deref());
    if report.status != Status::Pass {
        return Err(RecordPayloadError::AnchorInclusion(report));
    }
    Ok(RecordPayloadAnswer::Payload(envelope.artifact))
}
