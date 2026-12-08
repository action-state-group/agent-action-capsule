// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The record corpus holds each combination once, and the signer and other
// cases of a combination differ in key_id alone.
func TestRecordCorpusCoversEveryCombination(t *testing.T) {
	var corpus struct {
		Cases []struct {
			Name   string
			Record map[string]interface{}
			Keys   []string
		}
	}
	require.NoError(t, json.Unmarshal(Generate()["record/vectors.json"], &corpus))
	byName := map[string]int{}
	for i, c := range corpus.Cases {
		byName[c.Name] = i
	}
	require.Len(t, byName, 16)
	require.Len(t, corpus.Cases, 16)
	for _, alg := range []string{"mldsa65", "mldsa87"} {
		for _, kid := range []string{"sha256", "sha384"} {
			for _, keyID := range []string{"sha256", "sha384"} {
				prefix := alg + "-kid-" + kid + "-keyid-" + keyID + "-"
				i, hasSigner := byName[prefix+"signer"]
				j, hasOther := byName[prefix+"other"]
				require.True(t, hasSigner && hasOther, prefix)
				signer, other := corpus.Cases[i], corpus.Cases[j]
				assert.Equal(t, signer.Keys, other.Keys, prefix)
				assert.NotEqual(t, signer.Record["key_id"], other.Record["key_id"], prefix)
				delete(signer.Record, "key_id")
				delete(other.Record, "key_id")
				assert.Equal(t, signer.Record, other.Record, prefix)
			}
		}
	}
}

// The committed vectors/pq-mldsa/ is exactly what the generator writes.
func TestCommittedVectorsRegenerate(t *testing.T) {
	dir := filepath.Join("..", "..", "..", "vectors", "pq-mldsa")
	files := Generate()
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
