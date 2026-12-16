// SPDX-License-Identifier: BSD-3-Clause
package bundle

import (
	"testing"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"

	"github.com/action-state-group/agent-action-capsule/go/witness"
)

// The cll-checkpoint kind is one fixed form: tag 18 and an empty unprotected
// header (interop profile v2, "cll-checkpoint"; a non-empty unprotected
// header is "not well formed"). The signature does not cover that header, so
// checkpointed-local-log may accept content there; this verifier refuses it
// itself, before the signature, whichever checkpointed-local-log it is built
// against.
func TestACheckpointWithAnUnprotectedHeaderEntryIsNotWellFormed(t *testing.T) {
	for name, entry := range unprotectedEntries {
		t.Run(name, func(t *testing.T) {
			genuine, altered := checkpointWithUnprotectedEntry(t, entry)
			_, err := witness.ParseSignedCheckpoint(genuine)
			require.NoError(t, err, "the unchanged checkpoint parses")

			_, err = witness.ParseSignedCheckpoint(altered)
			require.ErrorIs(t, err, witness.ErrCheckpointUnprotectedHeader)
		})
	}
}

// A text label, and a label COSE would type-check (9 is a countersignature
// slot; checkpointed-local-log main treats the header as opaque).
var unprotectedEntries = map[string]map[interface{}]interface{}{
	"text label":                  {"x-note": "added"},
	"label COSE would type-check": {uint64(9): "added"},
}

// Both bundle callers report it as malformed, not as an invalid signature
// (a key covers it) and not as withheld (no key covers it).
func TestBundleCallersReadAnUnprotectedHeaderEntryAsMalformed(t *testing.T) {
	for name, entry := range unprotectedEntries {
		_, altered := checkpointWithUnprotectedEntry(t, entry)
		stated := map[string]interface{}{"checkpoint": map[string]interface{}{"cose": strictB64URL.EncodeToString(altered)}}
		for _, trusted := range [][]checkpoint.TrustedSigner{nil, {}} {
			claim, _, _ := VerifyCheckpointWithKeys(stated, trusted)
			require.Equal(t, ClaimResult{Status: "fail", Findings: []string{"checkpoint_signature_malformed"}}, claim, name)
			_, _, outcome := signedCheckpointOf(map[string]interface{}{"checkpoint": stated["checkpoint"]}, trusted)
			require.Equal(t, checkpoint.OutcomeMalformed, outcome, name)
		}
	}
}

// checkpointWithUnprotectedEntry returns a genuine checkpoint and the same
// statement with one unprotected header entry (the signature does not cover
// that header).
func checkpointWithUnprotectedEntry(t *testing.T, entry map[interface{}]interface{}) (genuine, altered []byte) {
	t.Helper()
	source, _, _ := testChain(t)
	genuine, err := source.Checkpoint(t.Context())
	require.NoError(t, err)

	var tagged cbor.Tag
	require.NoError(t, cbor.Unmarshal(genuine, &tagged))
	require.Equal(t, uint64(18), tagged.Number)
	parts, ok := tagged.Content.([]interface{})
	require.True(t, ok)
	require.Len(t, parts, 4)
	parts[1] = entry
	altered, err = cbor.Marshal(cbor.Tag{Number: 18, Content: parts})
	require.NoError(t, err)
	return genuine, altered
}
