// SPDX-License-Identifier: BSD-3-Clause

package witness

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// VerifyCOSEReceiptUnder holds the receipt's alg to the key type itself,
// whatever key a caller selected: an ML-DSA-65 receipt verifies only under
// the AKP key of alg -49, and an EdDSA receipt only under the OKP key.
// Strict EdDSA itself is covered by the anchor-witness tests, not here.
func TestVerifyCOSEReceiptUnderHoldsAlgToKey(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "vectors", "pq-mldsa", "reanchor", "vectors.json"))
	require.NoError(t, err)
	var corpus struct {
		TrustedKeys []string `json:"trusted_keys"`
		Cases       []struct {
			Name           string `json:"name"`
			CapsuleReceipt string `json:"capsule_receipt"`
			Statements     []struct {
				JSON    string `json:"json"`
				Receipt string `json:"receipt"`
			} `json:"statements"`
			Expected struct {
				Hops []struct {
					Digest string `json:"digest"`
				} `json:"hops"`
			} `json:"expected"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(data, &corpus))
	var keys []cosekey.Key
	for _, encoded := range corpus.TrustedKeys {
		raw, err := hex.DecodeString(encoded)
		require.NoError(t, err)
		key, err := cosekey.Parse(raw)
		require.NoError(t, err)
		keys = append(keys, key)
	}
	require.Len(t, keys, 3)
	ed, ml65, ml87 := keys[0], keys[1], keys[2] // the generator's order
	positive := corpus.Cases[0]
	require.Equal(t, "pos-ed25519-to-mldsa65", positive.Name)

	receipt, err := hex.DecodeString(positive.Statements[0].Receipt)
	require.NoError(t, err)
	leaf := sha256.Sum256([]byte(positive.Statements[0].JSON))
	_, err = VerifyCOSEReceiptUnder(receipt, leaf[:], ml65)
	assert.NoError(t, err)
	_, err = VerifyCOSEReceiptUnder(receipt, leaf[:], ml87)
	assert.ErrorContains(t, err, "does not fit")
	_, err = VerifyCOSEReceiptUnder(receipt, leaf[:], ed)
	assert.ErrorContains(t, err, "does not fit")

	tampered := bytes.Clone(receipt)
	tampered[len(tampered)-1] ^= 1 // the signature is the last item
	_, err = VerifyCOSEReceiptUnder(tampered, leaf[:], ml65)
	assert.ErrorContains(t, err, "signature")

	original, err := hex.DecodeString(positive.CapsuleReceipt)
	require.NoError(t, err)
	capsuleID, err := hex.DecodeString(positive.Expected.Hops[1].Digest)
	require.NoError(t, err)
	_, err = VerifyCOSEReceiptUnder(original, capsuleID, ed)
	assert.NoError(t, err)
	_, err = VerifyCOSEReceiptUnder(original, capsuleID, ml65)
	assert.ErrorContains(t, err, "does not fit")

	// The anchor-witness entry point still refuses an ML-DSA receipt, and says
	// which function takes one.
	_, err = VerifyCOSEReceipt(receipt, leaf[:], nil)
	assert.ErrorContains(t, err, "is not EdDSA (-8), Ed25519 (-19) or ES256 (-7); VerifyCOSEReceiptUnder takes ML-DSA")
}
