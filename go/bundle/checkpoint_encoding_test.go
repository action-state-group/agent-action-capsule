// SPDX-License-Identifier: BSD-3-Clause
package bundle

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"
)

// The log floor is 0.18.0 because below it one Bundle could get two verdicts by installed version.
// This pins the verdict the floor gives.
func TestTheCheckpointVerdictTheLogFloorFixes(t *testing.T) {
	source, caps, _ := testChain(t)
	built, err := BuildEvidenceBundle(t.Context(), source, BuildOptions{Root: cid(caps[2]), IntervalFrom: 1})
	require.NoError(t, err)
	bundle := roundTrip(t, built)
	stated, ok := bundle["checkpoint"].(map[string]interface{})
	require.True(t, ok)
	// SAFETY: BuildEvidenceBundle states cose as a string, and roundTrip keeps it one.
	genuine, err := strictB64URL.DecodeString(stated["cose"].(string))
	require.NoError(t, err)

	read := func(extra []byte) ClaimResult {
		stated["cose"] = strictB64URL.EncodeToString(resignedWithClaim(t, genuine, extra))
		claim, _, _ := VerifyCheckpointWithKeys(bundle, nil)
		return claim
	}

	plain := read([]byte{0x01})
	require.NotEqual(t, "fail", plain.Status, "the first re-signed checkpoint: %v", plain.Findings)
	require.Equal(t, ClaimResult{Status: "fail", Findings: []string{"checkpoint_signature_malformed"}},
		read([]byte{0xc2, 0x41, 0x01}))
}

// resignedWithClaim is genuine with one more claim, "x", whose value is the
// encoded item value, signed again by the log's key.
func resignedWithClaim(t *testing.T, genuine, value []byte) []byte {
	t.Helper()
	var tagged cbor.Tag
	require.NoError(t, cbor.Unmarshal(genuine, &tagged))
	parts, ok := tagged.Content.([]interface{})
	require.True(t, ok)
	require.Len(t, parts, 4)

	var claims map[string]interface{}
	// SAFETY: a COSE_Sign1's third element, the payload, is a byte string.
	require.NoError(t, cbor.Unmarshal(parts[2].([]byte), &claims))
	claims["x"] = 0
	mode, err := cbor.CoreDetEncOptions().EncMode()
	require.NoError(t, err)
	payload, err := mode.Marshal(claims)
	require.NoError(t, err)
	placeholder := []byte{0x61, 'x', 0x00}
	require.Equal(t, 1, bytes.Count(payload, placeholder))
	payload = bytes.Replace(payload, placeholder, append([]byte{0x61, 'x'}, value...), 1)

	signed, err := mode.Marshal([]interface{}{"Signature1", parts[0], []byte{}, payload})
	require.NoError(t, err)
	parts[2], parts[3] = payload, ed25519.Sign(logKey, signed)
	out, err := mode.Marshal(cbor.Tag{Number: 18, Content: parts})
	require.NoError(t, err)
	return out
}
