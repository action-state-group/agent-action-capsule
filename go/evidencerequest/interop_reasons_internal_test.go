package evidencerequest

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// Profile §9.1 registers the ten reasons of the request draft, whatever the
// request asks for.
func TestTheTenReasonsAreRegisteredUnderEveryRequest(t *testing.T) {
	assert.Len(t, RefusalReasons, 10)
	for _, reason := range RefusalReasons {
		r := Refusal{Reason: reason, IssuedAt: "2026-09-28T00:00:00Z", RequestDigest: strings.Repeat("a", 64)}
		assert.True(t, r.Conforming(), reason)
		for _, profile := range []string{ProfileID, "evidence-interop/2", "evidence-interop/9"} {
			assert.True(t, r.ConformingUnder(profile), "%s under %s", reason, profile)
		}
	}
}

// Profile §6.3: the signing input is chosen by what the request asks for, and
// either one is allowed when it asks for an identifier not implemented.
func TestRefusalSigningInputs(t *testing.T) {
	ref := map[string]any{"issued_at": "t", "reason": "r", "request_digest": "d", "policy_digest": "p", "detail": "x", "key_id": "k", "sig": "s"}
	three := refusalBody{issuedAt: member{"t", true}, reason: member{"r", true}, requestDigest: member{"d", true}}
	four := three
	four.policyDigest = member{"p", true}
	read := func() replyMembers {
		m, ok := readReplyMembers(ref)
		assert.True(t, ok)
		return m
	}
	of := func(value any) member { return member{value, value != nil} }
	for _, c := range []struct {
		asked       any
		implemented []string
		want        []refusalBody
	}{
		{ProfileID, Profiles, []refusalBody{four}},
		{nil, Profiles, []refusalBody{three}},
		{ProfileID, nil, []refusalBody{three}},
		{"evidence-interop/2", Profiles, []refusalBody{three, four}},
		{uint64(7), Profiles, []refusalBody{three, four}},
	} {
		assert.Equal(t, c.want, refusalSigningInputs(read(), of(c.asked), c.implemented), "%v under %v", c.asked, c.implemented)
	}
	assert.True(t, refusalPolicyDigestMalformed(read(), of(ProfileID), Profiles))
	assert.False(t, refusalPolicyDigestMalformed(read(), of(nil), Profiles), "outside the signature under ER alone")
	assert.False(t, refusalPolicyDigestMalformed(read(), of(ProfileID), nil), "a verifier without the profile does not read it as signed")
	ref["policy_digest"] = strings.Repeat("a", 64)
	assert.False(t, refusalPolicyDigestMalformed(read(), of(ProfileID), Profiles))
	delete(ref, "policy_digest")
	assert.Equal(t, []refusalBody{three}, refusalSigningInputs(read(), of(ProfileID), Profiles))
}
