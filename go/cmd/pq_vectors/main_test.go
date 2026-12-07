// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The committed vectors/pq-mldsa/ and vectors/cnsa-sha384/ are exactly what
// the generator writes.
func TestCommittedVectorsRegenerate(t *testing.T) {
	t.Run("pq-mldsa", func(t *testing.T) { committedEqual(t, "pq-mldsa", Generate()) })
	t.Run("cnsa-sha384", func(t *testing.T) { committedEqual(t, "cnsa-sha384", GenerateCNSA()) })
}

func committedEqual(t *testing.T, set string, files map[string][]byte) {
	dir := filepath.Join("..", "..", "..", "vectors", set)
	committed := 0
	err := filepath.WalkDir(dir, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		committed++
		rel, err := filepath.Rel(dir, path)
		require.NoError(t, err)
		_, generated := files[filepath.ToSlash(rel)]
		assert.True(t, generated, "%s is committed but not generated", rel)
		return nil
	})
	require.NoError(t, err)
	assert.Equal(t, len(files), committed)
	for name, want := range files {
		got, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
		require.NoError(t, err, name)
		assert.Equal(t, string(want), string(got), "%s differs from a fresh run of the generator", name)
	}
}
