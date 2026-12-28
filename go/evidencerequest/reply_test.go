// SPDX-License-Identifier: Apache-2.0

package evidencerequest_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"

	er "github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A request whose profile is the empty string names an identifier no
// responder implements (profile §3.3 step 4), so its refusal may be signed
// over either signing input; one that names no profile has only the three ERV
// A7 members (§6.3).
func TestRefusalEmptyProfileIsNotNoProfile(t *testing.T) {
	key := ed25519.NewKeyFromSeed([]byte(strings.Repeat("e", ed25519.SeedSize)))
	// SAFETY: ed25519.PrivateKey.Public returns an ed25519.PublicKey.
	keyID := hex.EncodeToString(key.Public().(ed25519.PublicKey))
	policy, req := digestOf("policy"), digestOf("req")
	base := er.Refusal{RequestDigest: req, Reason: er.ReasonRequestMalformed, IssuedAt: "2026-10-12T00:00:45Z", KeyID: keyID}
	sign := func(policyDigest string) string {
		members := map[string]any{"issued_at": base.IssuedAt, "reason": base.Reason, "request_digest": req}
		if policyDigest != "" {
			members["policy_digest"] = policyDigest
		}
		body, err := er.EncodeJCS(members)
		require.NoError(t, err)
		return hex.EncodeToString(ed25519.Sign(key, body))
	}
	refusal := func(policyDigest, signedPolicy string) er.Refusal {
		r := base
		r.PolicyDigest, r.Sig = policyDigest, sign(signedPolicy)
		return r
	}
	empty, named := "", er.ProfileID

	for _, c := range []struct {
		name                       string
		refusal                    er.Refusal
		none, emptyText, profileID bool
	}{
		{"three members signed", refusal("", ""), true, true, true},
		{"policy_digest signed", refusal(policy, policy), false, true, true},
		{"policy_digest added after signing", refusal(policy, ""), true, true, false},
		{"policy_digest signed and not a digest", refusal("not a digest", "not a digest"), false, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			for asked, want := range map[*string]bool{nil: c.none, &empty: c.emptyText, &named: c.profileID} {
				label := "no profile"
				if asked != nil {
					label = "profile " + *asked
				}
				assert.Equal(t, want, c.refusal.VerifyForAsked(asked, keyID, req) == nil, label)
				for _, mediaType := range []string{er.MediaTypeJSON, er.MediaTypeCBOR} {
					octets, err := er.Encode(mediaType, c.refusal.Value())
					require.NoError(t, err)
					m := er.Message{Octets: octets, MediaType: mediaType}
					assert.Equal(t, want, er.CheckRefusalAsked(m, asked).Conformant, label+" "+mediaType)
					if asked == nil {
						assert.Equal(t, er.CheckRefusalAsked(m, nil), er.CheckRefusalUnder(m, ""), `"" stays no profile there`)
					}
				}
			}
			assert.Equal(t, c.none, c.refusal.VerifyForProfile("", keyID, req) == nil, `"" stays no profile there`)
			assert.Equal(t, c.none, c.refusal.VerifyUnder("") == nil, `"" stays no profile there`)
		})
	}
	signed := refusal(policy, policy)
	assert.Error(t, signed.VerifyForAsked(&empty, digestOf("other key"), req), "another responder's key")
	assert.Error(t, signed.VerifyForAsked(&empty, keyID, digestOf("other")), "another request")
}
