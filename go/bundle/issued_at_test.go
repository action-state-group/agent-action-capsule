// SPDX-License-Identifier: BSD-3-Clause

package bundle

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/witness"
	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"
	"github.com/veraison/go-cose"
)

// The draft -01 fallback reads the time the same way.
func TestEarlierFormIssuedAtIsReadByItsExactName(t *testing.T) {
	both := claimsNamed(t, true, func(claims map[interface{}]interface{}) { //nolint:antislop // COSE claims
		claims["ISSUED_AT"] = "2020-01-01T00:00:00Z"
	})
	require.True(t, isEarlierForm(both, nil))
	signed, err := parseCheckpoint(both, nil)
	require.NoError(t, err)
	require.Equal(t, "2026-12-18T00:00:00Z", signed.Timestamp)
	want := witness.CheckpointDigest(witness.SignedCheckpoint{LogID: signed.LogID, MMRSize: signed.MMRSize, Root: signed.Root,
		KeyID: signed.KeyID, Timestamp: "2026-12-18T00:00:00Z"})
	require.Equal(t, want, witness.CheckpointDigest(signed))

	only := claimsNamed(t, true, func(claims map[interface{}]interface{}) { //nolint:antislop // COSE claims
		claims["ISSUED_AT"] = claims["issued_at"]
		delete(claims, "issued_at")
	})
	_, err = parseCheckpoint(only, nil)
	require.Error(t, err)
}

// claimsNamed is a validly signed checkpoint of the given form whose claims
// are changed by edit and signed again with the same key.
func claimsNamed(t *testing.T, legacy bool, edit func(claims map[interface{}]interface{})) []byte { //nolint:antislop // COSE claims, keyed by integer or text labels
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := checkpoint.NewEd25519Signer(private)
	require.NoError(t, err)
	root := sha256.Sum256([]byte("leaf"))
	payload, err := checkpoint.Payload{LogID: "log:test", KeyID: hex.EncodeToString(public), MMRSize: 1,
		Root: hex.EncodeToString(root[:]), Timestamp: time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)}.CanonicalJSON()
	require.NoError(t, err)
	sign := signer.SignCheckpoint
	if legacy {
		sign = signer.SignCheckpointLegacy
	}
	statement, err := sign(context.Background(), payload, [][]byte{root[:]}, nil, nil)
	require.NoError(t, err)
	var message cose.Sign1Message
	require.NoError(t, message.UnmarshalCBOR(statement))
	var claims map[interface{}]interface{}
	require.NoError(t, cbor.Unmarshal(message.Payload, &claims))
	edit(claims)
	mode, err := cbor.CoreDetEncOptions().EncMode()
	require.NoError(t, err)
	message.Payload, err = mode.Marshal(claims)
	require.NoError(t, err)
	message.Signature = nil
	coseSigner, err := cose.NewSigner(cose.AlgorithmEdDSA, private)
	require.NoError(t, err)
	require.NoError(t, message.Sign(rand.Reader, nil, coseSigner))
	statement, err = message.MarshalCBOR()
	require.NoError(t, err)
	return statement
}
