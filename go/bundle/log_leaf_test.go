// SPDX-License-Identifier: BSD-3-Clause

package bundle

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/stretchr/testify/require"
)

// bundleLeaf is the MMR leaf of a log entry that the Evidence Bundle draft
// fixes ("The log entry of a record"): SHA-256(0x00 || entry). These tests
// append it as a finished leaf, so they do not depend on the leaf the
// checkpointed-local-log library writes by default.
func bundleLeaf(entry []byte) []byte {
	leaf := sha256.Sum256(append([]byte{0}, entry...))
	return leaf[:]
}

func appendBundleLeaf(t *testing.T, tree *mmr.Tree, identity string) {
	t.Helper()
	require.Regexp(t, hex64RE, identity)
	entry, err := hex.DecodeString(identity)
	require.NoError(t, err)
	_, err = tree.AppendLeafValue(bundleLeaf(entry))
	require.NoError(t, err)
}

// indexBundleLeaves appends the distinct hex identities to an empty store and indexes
// them, so the runner that follows only has the checkpoint to sign.
func indexBundleLeaves(t *testing.T, store interface {
	cll.EntryStore
	cll.CheckpointStateStore
}, identities []string, at time.Time) {
	t.Helper()
	tree, err := mmr.New(nil)
	require.NoError(t, err)
	for _, identity := range identities {
		value, err := hex.DecodeString(identity)
		require.NoError(t, err)
		result, err := store.Append(t.Context(), cll.AppendInput{Value: value, AppendedAt: at})
		require.NoError(t, err)
		require.Equal(t, cll.AppendInserted, result.Outcome, "a store keeps a repeated entry once")
		appendBundleLeaf(t, tree, identity)
	}
	state, err := store.LoadCLL(t.Context())
	require.NoError(t, err)
	require.Zero(t, state.Size)
	state.Size, state.Nodes = tree.Size(), tree.Nodes()
	state.IndexedSeq, state.FirstPendingAt = uint64(len(identities)), &at
	require.NoError(t, store.CommitCLL(t.Context(), 0, nil, state))
}
