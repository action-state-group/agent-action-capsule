// SPDX-License-Identifier: BSD-3-Clause
package verify_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/action-state-group/agent-action-capsule/go/verify"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// DecodeCapsuleJSON reads a JSON text as UTF-8 with no byte order mark and
// refuses a leading mark, UTF-16, UTF-32 and invalid UTF-8, as Python,
// TypeScript and Rust do (vectors/json-encoding/, #1043).
func TestDecodeCapsuleJSONEncodingVectors(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "vectors", "json-encoding", "cases.json"))
	require.NoError(t, err)
	var doc struct {
		Cases []struct {
			ID     string      `json:"id"`
			Accept bool        `json:"accept"`
			Hex    string      `json:"hex"`
			Value  interface{} `json:"value"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(data, &doc))
	require.Len(t, doc.Cases, 15)
	for _, c := range doc.Cases {
		t.Run(c.ID, func(t *testing.T) {
			text, err := hex.DecodeString(c.Hex)
			require.NoError(t, err)
			got, err := verify.DecodeCapsuleJSON(text)
			if !c.Accept {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			want, err := json.Marshal(c.Value)
			require.NoError(t, err)
			have, err := json.Marshal(got)
			require.NoError(t, err)
			assert.JSONEq(t, string(want), string(have))
		})
	}
}

// DecodeFragment reads the same bytes as an unpadded base64url Bundle fragment
// and refuses the same cases (vectors/json-encoding/, #1043).
func TestDecodeFragmentEncodingVectors(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "vectors", "json-encoding", "cases.json"))
	require.NoError(t, err)
	var doc struct {
		Cases []struct {
			ID       string      `json:"id"`
			Accept   bool        `json:"accept"`
			Fragment string      `json:"fragment"`
			Value    interface{} `json:"value"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(data, &doc))
	require.Len(t, doc.Cases, 15)
	for _, c := range doc.Cases {
		t.Run(c.ID, func(t *testing.T) {
			got, err := bundle.DecodeFragment(c.Fragment)
			if !c.Accept {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			want, err := json.Marshal(c.Value)
			require.NoError(t, err)
			have, err := json.Marshal(got)
			require.NoError(t, err)
			assert.JSONEq(t, string(want), string(have))
		})
	}
}
