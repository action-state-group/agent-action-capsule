// SPDX-License-Identifier: Apache-2.0

package evidencerequest

import "fmt"

// The members the formats fix, read from a decoded object by their exact
// names: a member spelled otherwise is an unknown member and is not read here.
// Each keeps whether it is present and the value as carried, whose type the
// reader of the member checks.

// member is one member of a received object.
type member struct {
	value   any
	present bool
}

// text is the value when it is a text string.
func (m member) text() (string, bool) {
	s, ok := m.value.(string)
	return s, ok
}

// replyMembers are the members of an envelope (profile §6.2) and of a refusal
// (§6.3).
type replyMembers struct {
	profile, requestDigest, subject, derivation, anchor, artifactDigest, verification member
	responder, issuedAt, sig, artifact, verificationContent                           member
	reason, keyID, detail, policyDigest                                               member
	// envelopeInput makes the EnvelopeSigningInput of the object read, only
	// when a signature is checked.
	envelopeInput func() []byte
}

// readReplyMembers reads v, or reports false when v is not a map.
func readReplyMembers(v any) (replyMembers, bool) {
	object, ok := v.(map[string]any)
	if !ok {
		return replyMembers{}, false
	}
	read := func(name string) member {
		value, present := object[name]
		return member{value, present}
	}
	return replyMembers{
		profile: read("profile"), requestDigest: read("request_digest"), subject: read("subject"),
		derivation: read("derivation"), anchor: read("anchor"), artifactDigest: read("artifact_digest"),
		verification: read("verification"), responder: read("responder"), issuedAt: read("issued_at"), sig: read("sig"),
		artifact: read("artifact"), verificationContent: read("verification_content"), reason: read("reason"),
		keyID: read("key_id"), detail: read("detail"), policyDigest: read("policy_digest"),
		envelopeInput: func() []byte { return EnvelopeSigningInput(object) },
	}, true
}

// requestMembers are the members of a retained request a verifier compares a
// reply with. The request need not conform, so it is not a Request.
type requestMembers struct {
	profile, subject, derivation, coverage member
}

// readRequestMembers reads v, or reports false when v is not a map.
func readRequestMembers(v any) (requestMembers, bool) {
	object, ok := v.(map[string]any)
	if !ok {
		return requestMembers{}, false
	}
	read := func(name string) member {
		value, present := object[name]
		return member{value, present}
	}
	return requestMembers{profile: read("profile"), subject: read("subject"), derivation: read("derivation"), coverage: read("coverage")}, true
}

// requirementFacts are what §8 reads of a contract requirement. The zero
// value is a requirement the verifier does not hold.
type requirementFacts struct {
	// shape is native-outcome, abstract-outcome, native-obligation,
	// abstract-obligation or the requirement's own profile.
	shape                 string
	onMissing, onConflict any
	// effectiveFrom is clause.effective_from. Any shape may carry it
	// (§11.3.4).
	effectiveFrom member
	outOfScope    bool
}

// readRequirement reads v, a requirement of the contract held.
func readRequirement(v any) requirementFacts {
	req, _ := v.(map[string]any)
	if req == nil {
		return requirementFacts{}
	}
	var out requirementFacts
	profile, hasProfile := req["profile"]
	if !hasProfile {
		profile = "outcome"
	}
	if profile == "outcome" || profile == "obligation" {
		_, hasRule := req["evidence_rule"]
		kind := "abstract"
		if hasRule || !hasProfile {
			kind = "native"
		}
		out.shape = fmt.Sprintf("%s-%v", kind, profile)
	} else {
		out.shape, _ = profile.(string)
	}
	uncertainty, _ := req["uncertainty"].(map[string]any)
	out.onMissing, out.onConflict = uncertainty["on_missing"], uncertainty["on_conflict"]
	clause, _ := req["clause"].(map[string]any)
	out.effectiveFrom.value, out.effectiveFrom.present = clause["effective_from"]
	out.outOfScope, _ = req["out_of_scope_allowed"].(bool)
	return out
}

// appliesFrom is the date §8.3 copies into the claim, or "" when the
// requirement states none.
func (r requirementFacts) appliesFrom() string {
	s, _ := r.effectiveFrom.value.(string)
	return s
}

// outOfScopeAllowed is the requirement's switch: only a native shape carries
// it, so the same member on an open stub or an abstract shape grants nothing.
func (r requirementFacts) outOfScopeAllowed() bool {
	return (r.shape == "native-outcome" || r.shape == "native-obligation") && r.outOfScope
}
