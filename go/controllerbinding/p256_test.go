// SPDX-License-Identifier: BSD-3-Clause

package controllerbinding_test

import (
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	cb "github.com/action-state-group/agent-action-capsule/go/controllerbinding"
)

// x(R) >= n (CB §4.1): the key is solved from the signature, Q = u2^-1 (R -
// u1 G) with R the point of least x >= n, so nobody holds its private key.
// The same triple is in the Python, TypeScript and Rust p256 tests, and the
// Python test confirms it with an independent ECDSA implementation.
const (
	xRWrapsKey = "023779ece93630d3ecb41ca8f3f81dafb23ceb56e8e48fe1b28f013da5184eb640"
	xRWrapsMsg = "controller-binding-v0: x(R) >= n known-answer test"
	xRWrapsSig = "0000000000000000000000000000000000000000000000000000000000000003" +
		"0000000000000000000000000000000000000000000000000000000000000001"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

func TestVerifyP256ComparesXOfRModN(t *testing.T) {
	key, sig := mustHex(t, xRWrapsKey), mustHex(t, xRWrapsSig)
	assert.True(t, cb.VerifyP256(key, []byte(xRWrapsMsg), sig))
	assert.False(t, cb.VerifyP256(key, []byte(xRWrapsMsg+"."), sig))
}

func TestVerifyP256RefusesWhatIsNotACompressedPoint(t *testing.T) {
	key, sig := mustHex(t, xRWrapsKey), mustHex(t, xRWrapsSig)
	msg := []byte(xRWrapsMsg)
	assert.False(t, cb.VerifyP256(append([]byte{4}, key[1:]...), msg, sig), "prefix 04")
	assert.False(t, cb.VerifyP256(key[:32], msg, sig), "32 octets")
	// x = p + 5 is not below p: it is refused, never reduced (x = 5 is on
	// the curve, so a verifier that reduced it would decode a point).
	tooLarge := mustHex(t, "02ffffffff00000001000000000000000000000001000000000000000000000004")
	assert.False(t, cb.VerifyP256(tooLarge, msg, sig), "x >= p")
}

// TestP256BindingPairAPI reads valid-p256-key, p256-revoked and
// p256-revoked-high-s through the pair API on the two keys each binds (CB
// §6.2): the binding applies to them, a revocation by the p256 key stops it,
// and the same revocation with a high-S signature does not.
func TestP256BindingPairAPI(t *testing.T) {
	data := readCorpus(t)
	byID := map[string]vectorCase{}
	for _, c := range data.Cases {
		byID[c.ID] = c
	}
	var bound struct {
		Keys []string `json:"keys"`
	}
	require.NoError(t, json.Unmarshal([]byte(byID["valid-p256-key"].Inputs.Binding.OctetsText), &bound))
	require.Len(t, bound.Keys, 2)
	a, b := bound.Keys[0], bound.Keys[1]

	report, _, _ := runCase(t, byID["valid-p256-key"], data.CredentialMethod)
	assert.True(t, report.BindsPair(a, b))
	assert.True(t, report.AppliesTo(b, a))
	report, _, _ = runCase(t, byID["p256-revoked"], data.CredentialMethod)
	assert.True(t, report.BindsPair(a, b))
	assert.False(t, report.AppliesTo(a, b))
	report, _, _ = runCase(t, byID["p256-revoked-high-s"], data.CredentialMethod)
	assert.True(t, report.AppliesTo(a, b))
}
