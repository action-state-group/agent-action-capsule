// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The record corpus holds each combination once, each case's envelope kid and
// key_id are what its name says, and the signer and other cases of a
// combination differ in key_id alone.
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
	// The 16 combinations, then the key-resolution cases.
	require.Len(t, byName, 23)
	require.Len(t, corpus.Cases, 23)
	_, id := capsule()
	for _, alg := range []string{"mldsa65", "mldsa87"} {
		number := map[string]int{"mldsa65": algMLDSA65, "mldsa87": algMLDSA87}[alg]
		own := mldsaSigner(number, "record/"+alg)
		another := mldsaSigner(number, "record/"+alg+"-other")
		for _, kid := range []string{"sha256", "sha384"} {
			for _, keyID := range []string{"sha256", "sha384"} {
				prefix := alg + "-kid-" + kid + "-keyid-" + keyID + "-"
				i, hasSigner := byName[prefix+"signer"]
				j, hasOther := byName[prefix+"other"]
				require.True(t, hasSigner && hasOther, prefix)
				signer, other := corpus.Cases[i], corpus.Cases[j]
				assert.Equal(t, []string{hex.EncodeToString(another.key()), hex.EncodeToString(own.key())}, signer.Keys, prefix)
				assert.Equal(t, signer.Keys, other.Keys, prefix)
				kidBytes := thumbprint(own.key(), kid == "sha384")
				assert.Equal(t, hex.EncodeToString(envelope(number, kidBytes, id, own, nil)), signer.Record["signature"], prefix)
				assert.Equal(t, hex.EncodeToString(thumbprint(own.key(), keyID == "sha384")), signer.Record["key_id"], prefix)
				assert.Equal(t, hex.EncodeToString(thumbprint(another.key(), keyID == "sha384")), other.Record["key_id"], prefix)
				delete(signer.Record, "key_id")
				delete(other.Record, "key_id")
				assert.Equal(t, signer.Record, other.Record, prefix)
			}
		}
	}
}

// The committed vectors/pq-mldsa/ and vectors/cnsa-sha384/ are exactly what
// the generator writes.
func TestCommittedVectorsRegenerate(t *testing.T) {
	t.Run("pq-mldsa", func(t *testing.T) { committedEqual(t, "pq-mldsa", Generate()) })
	t.Run("cnsa-sha384", func(t *testing.T) { committedEqual(t, "cnsa-sha384", GenerateCNSA()) })
	// The other files of vectors/evidence-request/ come from the Python
	// generator, which pins this one's digest in its manifest.
	t.Run("evidence-request", func(t *testing.T) {
		got, err := os.ReadFile(filepath.Join("..", "..", "..", "vectors", "evidence-request", evidenceRequestFile))
		require.NoError(t, err)
		assert.Equal(t, string(EvidenceRequestCorpus()), string(got), "%s differs from a fresh run of the generator", evidenceRequestFile)
	})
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
