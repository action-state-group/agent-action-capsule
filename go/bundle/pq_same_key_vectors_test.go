// SPDX-License-Identifier: BSD-3-Clause
package bundle

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
)

// pqSameKeyCorpus mirrors vectors/pq-mldsa/same-key/vectors.json (bundle -04,
// composed/v1 Joins: a same_key join compares the key that verified, so the
// SHA-256 and SHA-384 thumbprints of one ML-DSA-87 key join).
type pqSameKeyCorpus struct {
	Count int `json:"count"`
	Cases []struct {
		ID       string                 `json:"id"`
		Keys     []string               `json:"keys"`
		Composed map[string]interface{} `json:"composed"`
		Expect   struct {
			ComposedDigest string `json:"composed_digest"`
			Members        []struct {
				ID, Body, Digest string
			} `json:"members"`
			Closure string `json:"composition_closure"`
			Joins   []struct {
				Members    []string `json:"members"`
				Declared   string   `json:"declared"`
				Derived    string   `json:"derived"`
				Result     string   `json:"result"`
				KeySources []struct {
					Member, Source string
				} `json:"key_sources"`
				Keys []struct {
					Member, Key string
				} `json:"keys"`
			} `json:"joins"`
			Corroboration []struct {
				Members   []string `json:"members"`
				Result    string   `json:"result"`
				Reasons   []string `json:"reasons"`
				Report    string   `json:"report"`
				Qualifier string   `json:"qualifier"`
			} `json:"corroboration"`
		} `json:"expect"`
	} `json:"cases"`
}

func TestPQSameKeyVectors(t *testing.T) {
	_, filename, _, _ := runtime.Caller(0)
	data, err := os.ReadFile(filepath.Join(filepath.Dir(filename), "..", "..", "vectors", "pq-mldsa", "same-key", "vectors.json"))
	require.NoError(t, err)
	// UseNumber: the verifier's JCS takes JSON numbers as json.Number.
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var corpus pqSameKeyCorpus
	require.NoError(t, decoder.Decode(&corpus))
	require.Len(t, corpus.Cases, 6)
	require.Equal(t, len(corpus.Cases), corpus.Count)

	for _, tc := range corpus.Cases {
		t.Run(tc.ID, func(t *testing.T) {
			keys := make([]cosekey.Key, len(tc.Keys))
			for i, h := range tc.Keys {
				raw, err := hex.DecodeString(h)
				require.NoError(t, err)
				keys[i], err = cosekey.Parse(raw)
				require.NoError(t, err)
			}
			got := VerifyComposed(tc.Composed, Options{CandidateKeys: keys})
			want := tc.Expect

			require.NotNil(t, got.ComposedDigest)
			assert.True(t, got.ComposedDigest.Matches)
			assert.Equal(t, want.ComposedDigest, got.ComposedDigest.Recomputed)

			require.Len(t, got.Members, len(want.Members))
			for i, m := range want.Members {
				assert.Equal(t, m.ID, got.Members[i].ID)
				assert.Equal(t, m.Body, got.Members[i].Body, m.ID)
				assert.Equal(t, m.Digest, got.Members[i].Digest, m.ID)
			}
			require.NotNil(t, got.CompositionClosure)
			assert.Equal(t, want.Closure, got.CompositionClosure.Status)

			require.Len(t, got.Joins, len(want.Joins), "%v", got.Findings)
			for i, wj := range want.Joins {
				gj := got.Joins[i]
				assert.Equal(t, wj.Members, gj.Members[:])
				assert.Equal(t, wj.Declared, gj.Declared)
				assert.Equal(t, wj.Derived, gj.Derived)
				assert.Equal(t, wj.Result, gj.Result)
				require.Len(t, gj.KeySources, len(wj.KeySources))
				for k, s := range wj.KeySources {
					assert.Equal(t, KeySource{Member: s.Member, Source: s.Source}, gj.KeySources[k])
				}
				require.Len(t, gj.Keys, len(wj.Keys))
				for k, key := range wj.Keys {
					assert.Equal(t, JoinKey{Member: key.Member, Key: key.Key}, gj.Keys[k])
				}
			}
			if want.Corroboration != nil {
				require.Len(t, got.Corroboration, len(want.Corroboration))
				for i, wc := range want.Corroboration {
					gc := got.Corroboration[i]
					assert.Equal(t, wc.Members, gc.Members[:])
					assert.Equal(t, wc.Result, gc.Result)
					assert.Equal(t, wc.Reasons, gc.Reasons)
					assert.Equal(t, wc.Report, gc.Report)
					assert.Equal(t, wc.Qualifier, gc.Qualifier)
				}
			}
		})
	}
}
