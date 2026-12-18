// SPDX-License-Identifier: BSD-3-Clause

package verify

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// vectors/cnsa-sha384/capsule: Class 1 verification of SHA-384 Capsules
// (draft-mih-scitt-agent-action-capsule-07, CNSA 2.0 profile): a typed
// SHA-384 Capsule ID, a chain that never mixes digest algorithms, and the
// error a verifier gives for a digest algorithm it does not implement.
func TestCNSACapsuleVectors(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "vectors", "cnsa-sha384", "capsule", "vectors.json"))
	require.NoError(t, err)
	var corpus struct {
		Count int `json:"count"`
		Cases []struct {
			Name     string   `json:"name"`
			Capsule  string   `json:"capsule"`
			Store    []string `json:"store"`
			Expected struct {
				OK                  bool              `json:"ok"`
				ErrorCodes          []string          `json:"error_codes"`
				CapsuleIDRecomputed *string           `json:"capsule_id_recomputed"`
				Derived             map[string]string `json:"derived"`
			} `json:"expected"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(data, &corpus))
	require.Equal(t, corpus.Count, len(corpus.Cases))
	require.NotZero(t, corpus.Count)
	for _, c := range corpus.Cases {
		t.Run(c.Name, func(t *testing.T) {
			capsule, err := DecodeCapsuleJSON([]byte(c.Capsule))
			require.NoError(t, err)
			var store []interface{}
			for _, text := range c.Store {
				stored, err := DecodeCapsuleJSON([]byte(text))
				require.NoError(t, err)
				store = append(store, stored)
			}
			result := Verify(capsule, store, nil)
			assert.Equal(t, c.Expected.OK, result.OK)
			codes := []string{}
			for _, finding := range result.Findings {
				if finding.Severity == "error" {
					codes = append(codes, finding.Code)
				}
			}
			assert.Equal(t, c.Expected.ErrorCodes, codes, "%v", result.Findings)
			assert.Equal(t, c.Expected.CapsuleIDRecomputed, result.CapsuleID)
			assert.Equal(t, c.Expected.Derived, result.Assurance)
		})
	}
}
