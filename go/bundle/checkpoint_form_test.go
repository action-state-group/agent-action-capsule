// SPDX-License-Identifier: BSD-3-Clause
package bundle

import (
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"

	"github.com/action-state-group/agent-action-capsule/go/witness"
)

// The cll-checkpoint kind is one fixed form: tag 18 and an empty unprotected
// header (interop profile v2, "cll-checkpoint"; a non-empty unprotected
// header is "not well formed"). The signature does not cover that header, so
// checkpointed-local-log may accept content there; this verifier refuses it
// itself. With the released checkpointed-local-log 0.8 pin that library
// refuses it first; against checkpointed-local-log main (CI) only this check
// does.
func TestACheckpointWithAnUnprotectedHeaderEntryIsNotWellFormed(t *testing.T) {
	source, _, _ := testChain(t)
	genuine, err := source.Checkpoint(t.Context())
	require.NoError(t, err)
	_, err = witness.ParseSignedCheckpoint(genuine)
	require.NoError(t, err, "the unchanged checkpoint parses")

	var tagged cbor.Tag
	require.NoError(t, cbor.Unmarshal(genuine, &tagged))
	require.Equal(t, uint64(18), tagged.Number)
	parts, ok := tagged.Content.([]interface{})
	require.True(t, ok)
	require.Len(t, parts, 4)
	parts[1] = map[interface{}]interface{}{"x-note": "added"}
	altered, err := cbor.Marshal(cbor.Tag{Number: 18, Content: parts})
	require.NoError(t, err)

	_, err = witness.ParseSignedCheckpoint(altered)
	require.Error(t, err)
}
