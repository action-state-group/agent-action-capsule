// SPDX-License-Identifier: BSD-3-Clause

package reanchor

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type corpus struct {
	TrustedKeys []string `json:"trusted_keys"`
	Count       int      `json:"count"`
	Cases       []struct {
		Name           string `json:"name"`
		Capsule        string `json:"capsule"`
		CapsuleReceipt string `json:"capsule_receipt"`
		Statements     []struct {
			JSON    string `json:"json"`
			Receipt string `json:"receipt"`
		} `json:"statements"`
		Expected struct {
			OK   bool `json:"ok"`
			Hops []struct {
				Kind   string `json:"kind"`
				Digest string `json:"digest"`
				Alg    int64  `json:"alg"`
			} `json:"hops"`
			Findings []struct {
				Code string `json:"code"`
				Hop  int    `json:"hop"`
			} `json:"findings"`
		} `json:"expected"`
	} `json:"cases"`
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

// vectors/pq-mldsa/reanchor: an Ed25519 receipt re-anchored under ML-DSA,
// and one break per way a hop can fail.
func TestReanchorVectors(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "vectors", "pq-mldsa", "reanchor", "vectors.json"))
	require.NoError(t, err)
	var c corpus
	require.NoError(t, json.Unmarshal(data, &c))
	require.Equal(t, c.Count, len(c.Cases))
	require.NotZero(t, c.Count)
	var trusted []cosekey.Key
	for _, encoded := range c.TrustedKeys {
		key, err := cosekey.Parse(mustHex(t, encoded))
		require.NoError(t, err)
		trusted = append(trusted, key)
	}
	for _, v := range c.Cases {
		t.Run(v.Name, func(t *testing.T) {
			chain := Chain{Capsule: []byte(v.Capsule), CapsuleReceipt: mustHex(t, v.CapsuleReceipt), Trusted: trusted}
			for _, s := range v.Statements {
				chain.Statements = append(chain.Statements, Statement{JSON: []byte(s.JSON), Receipt: mustHex(t, s.Receipt)})
			}
			result := Verify(chain)
			assert.Equal(t, v.Expected.OK, result.OK)
			require.Len(t, result.Hops, len(v.Expected.Hops))
			for i, hop := range v.Expected.Hops {
				assert.Equal(t, hop.Kind, result.Hops[i].Kind)
				assert.Equal(t, hop.Digest, result.Hops[i].Digest)
				assert.Equal(t, hop.Alg, result.Hops[i].Alg)
			}
			require.Len(t, result.Findings, len(v.Expected.Findings), "%v", result.Findings)
			for i, finding := range v.Expected.Findings {
				assert.Equal(t, finding.Code, result.Findings[i].Code)
				assert.Equal(t, finding.Hop, result.Findings[i].Hop)
			}
		})
	}
}

// A receipt with alg -19 (Ed25519) is held to an OKP key, as -8 is.
func TestKeyFitsEd25519BesideEdDSA(t *testing.T) {
	okp := cosekey.Key{Kty: cosekey.KtyOKP, Crv: cosekey.CrvEd25519, Pub: make([]byte, 32)}
	akp := cosekey.Key{Kty: cosekey.KtyAKP, Alg: cosekey.AlgMLDSA65}
	for _, alg := range []int64{cosekey.AlgEdDSA, cosekey.AlgEd25519} {
		if !keyFits(okp, alg) || keyFits(akp, alg) {
			t.Fatalf("alg %d must fit an OKP key and not an AKP key", alg)
		}
	}
}
