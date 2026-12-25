// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The committed directory is what the generator writes.
func TestCommittedVectorsAreTheGenerators(t *testing.T) {
	set := filepath.Join("..", "..", "..", "vectors", "bundle", "record-keys")
	base, err := os.ReadFile(filepath.Join(set, "..", "report-single-record.json"))
	require.NoError(t, err)
	for name, want := range Generate(base) {
		got, err := os.ReadFile(filepath.Join(set, name))
		require.NoError(t, err)
		assert.Equal(t, string(want), string(got), name)
	}
}
