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
	three := map[string]any{"issued_at": "t", "reason": "r", "request_digest": "d"}
	four := map[string]any{"issued_at": "t", "reason": "r", "request_digest": "d", "policy_digest": "p"}
	for _, c := range []struct {
		asked       any
		implemented []string
		want        []map[string]any
	}{
		{ProfileID, Profiles, []map[string]any{four}},
		{nil, Profiles, []map[string]any{three}},
		{ProfileID, nil, []map[string]any{three}},
		{"evidence-interop/2", Profiles, []map[string]any{three, four}},
		{uint64(7), Profiles, []map[string]any{three, four}},
	} {
		assert.Equal(t, c.want, refusalSigningInputs(ref, c.asked, c.implemented), "%v under %v", c.asked, c.implemented)
	}
	assert.True(t, refusalPolicyDigestMalformed(ref, ProfileID, Profiles))
	assert.False(t, refusalPolicyDigestMalformed(ref, nil, Profiles), "outside the signature under ER alone")
	assert.False(t, refusalPolicyDigestMalformed(ref, ProfileID, nil), "a verifier without the profile does not read it as signed")
	ref["policy_digest"] = strings.Repeat("a", 64)
	assert.False(t, refusalPolicyDigestMalformed(ref, ProfileID, Profiles))
	delete(ref, "policy_digest")
	assert.Equal(t, []map[string]any{three}, refusalSigningInputs(ref, ProfileID, Profiles))
}
