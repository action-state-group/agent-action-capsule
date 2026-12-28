// SPDX-License-Identifier: Apache-2.0

package evidencerequest

import (
	"bytes"
	"fmt"
)

// The requester's check of a record_payload/1 reply (ER -05 "The Record
// Payload", profile §6.2.3).

// recordHeaderMember is the Capsule member that carries the record's Evidence
// Layer header itself (§6.2.3).
const recordHeaderMember = "evidence_record_header"

// recordHeader is a record's Evidence Layer header: the member read of it, and
// its JCS form.
type recordHeader struct {
	// payloadCommitments is the header's payload_commitments as carried.
	payloadCommitments any
	body               []byte
}

// readRecordHeader is v as a header, or false when it is no JSON object or
// holds a value outside the profile's data model (§5.2).
func readRecordHeader(v any) (recordHeader, bool) {
	members, ok := v.(map[string]any)
	if !ok || !unsignedNumbers(v) {
		return recordHeader{}, false
	}
	body := jcsOrNil(v)
	return recordHeader{members["payload_commitments"], body}, body != nil
}

func unsignedNumbers(v any) bool {
	switch x := v.(type) { //nolint:antislop // walks an arbitrary decoded JSON value
	case JSONNumber:
		_, ok := UintValue(x)
		return ok
	case []any:
		for _, item := range x {
			if !unsignedNumbers(item) {
				return false
			}
		}
	case map[string]any:
		for _, item := range x {
			if !unsignedNumbers(item) {
				return false
			}
		}
	}
	return true
}

// payloadFailure is why the record in preimage does not commit artifactDigest
// as its one payload (§6.2.3), or "" when it does. carried is the
// record-header item, nil when the material has none; held is the header the
// requester holds, when it holds one. The record's own digest is the caller's
// to check.
func payloadFailure(preimage, carried []byte, artifactDigest any, held *recordHeader) string {
	value, err := DecodeJSON(preimage)
	record, ok := value.(map[string]any)
	if err != nil || !ok {
		return "the record-preimage is not one JSON object with no duplicate member"
	}
	var committed any = record
	for _, part := range []string{"model_attestation", "compute_attestation", "agent_input_digest"} {
		m, _ := committed.(map[string]any)
		committed = m[part]
	}
	var header recordHeader
	if inline, has := record[recordHeaderMember]; has {
		if carried != nil {
			return "a record-header is carried beside a record that carries its own header"
		}
		if header, ok = readRecordHeader(inline); !ok {
			return "the record's header is not a JSON object"
		}
		if Digest(header.body) == committed {
			return "the record binds its header both by commitment and by carrying it"
		}
	} else {
		if carried == nil {
			return "the record does not carry its header and the material has no record-header"
		}
		value, err := DecodeJSON(carried)
		if header, ok = readRecordHeader(value); err != nil || !ok {
			return "the record-header is not one well-formed JSON object"
		}
		if Digest(header.body) != committed {
			return "the record does not commit the carried record-header"
		}
	}
	payloads, ok := header.payloadCommitments.([]any)
	if !ok || len(payloads) != 1 {
		return "the record's header does not name exactly one payload commitment"
	}
	if !isDigestValue(payloads[0]) || payloads[0] != artifactDigest {
		return "the artifact is not the payload the record's header commits"
	}
	if held != nil && !bytes.Equal(held.body, header.body) {
		return "the record's header is not the one the requester holds"
	}
	return ""
}

// RecordPayloadCheck is what a requester holds when a record_payload/1 reply
// arrives, each value obtained independently of the reply.
type RecordPayloadCheck struct {
	// Request is the request exactly as sent.
	Request Message
	// Responder is the responder's key as pinned, lowercase hex.
	Responder string
	// Trust lists the checkpoint keys accepted (LogKeys).
	Trust TrustPolicy
	// AnchorDigest is the checkpoint digest the request pinned.
	AnchorDigest string
	// HeldHeader is the record's header as JSON octets, when the requester
	// holds it independently, for example from a page it verified; else nil.
	HeldHeader []byte
}

// VerifyRecordPayloadReply checks a whole record_payload/1 reply as the
// requester (ER -05 "The Record Payload", profile §6.2.3). It returns the
// payload the record commits, or the responder's signed refusal; exactly one
// of payload, refusal and err is set, and an empty payload is not nil.
//
// Every error is ErrInvalid: the request does not ask this question under
// ProfileID with that pin, the held header is not one, or the reply fails a
// check. A reply that fails a check is never a refusal.
func VerifyRecordPayloadReply(c RecordPayloadCheck, reply Message) (payload []byte, refusal *Refusal, err error) {
	asked := ParseRequest(c.Request)
	req := asked.Request
	if asked.Reason != "" || req.Profile != ProfileID || req.Derivation != DerivationRecordPayload ||
		req.Subject.Kind != SubjectRecord || req.Coverage.MinFreshness != nil || req.Coverage.ExpectedPin != c.AnchorDigest {
		return nil, nil, fmt.Errorf("%w: the request does not ask %s of a record under %s, pinning that anchor", ErrInvalid, DerivationRecordPayload, ProfileID)
	}
	var held *recordHeader
	if c.HeldHeader != nil {
		value, err := DecodeJSON(c.HeldHeader)
		header, ok := readRecordHeader(value)
		if err != nil || !ok {
			return nil, nil, fmt.Errorf("%w: the held header is not a JSON object", ErrInvalid)
		}
		held = &header
	}
	if reply.MediaType != c.Request.MediaType {
		return nil, nil, fmt.Errorf("%w: the reply is not in the request's encoding", ErrInvalid)
	}
	got, err := ParseReply(reply)
	if err != nil {
		return nil, nil, err
	}
	digest := Digest(c.Request.Octets)
	if got.Refusal != nil {
		if err := got.Refusal.VerifyForProfile(ProfileID, c.Responder, digest); err != nil {
			return nil, nil, err
		}
		return nil, got.Refusal, nil
	}
	e := got.Envelope
	if err := e.Verify(); err != nil {
		return nil, nil, err
	}
	switch {
	case e.Profile != ProfileID:
		return nil, nil, fmt.Errorf("%w: the envelope's profile is not %s", ErrInvalid, ProfileID)
	case e.Responder != c.Responder:
		return nil, nil, fmt.Errorf("%w: the envelope is signed by another key", ErrInvalid)
	case e.RequestDigest != digest:
		return nil, nil, fmt.Errorf("%w: request_digest is not the request's", ErrInvalid)
	case !isProfileTime(e.IssuedAt):
		return nil, nil, fmt.Errorf("%w: issued_at is not in the profile's time form", ErrInvalid)
	case e.Derivation != req.Derivation || !strictEqual(e.Subject.Value(), req.Subject.Value()):
		return nil, nil, fmt.Errorf("%w: the envelope answers another subject or derivation", ErrInvalid)
	case e.Anchor.Digest != c.AnchorDigest:
		return nil, nil, fmt.Errorf("%w: the envelope's anchor is not the checkpoint pinned", ErrInvalid)
	}
	bound := map[string]string{"envelope_signature": StatusPass, "artifact_digest": StatusPass, "verification_binding": StatusPass}
	signed, _ := readReplyMembers(e.signedValue())
	r := checkAnchorInclusion(signed, e.VerificationContent, bound, c.Trust, MaterialKinds, held)
	if r.Status != StatusPass {
		return nil, nil, fmt.Errorf("%w: anchor_inclusion is %s: %s", ErrInvalid, r.Status, r.Detail)
	}
	return append([]byte{}, e.Artifact...), nil, nil
}
