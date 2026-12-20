// SPDX-License-Identifier: BSD-3-Clause
package verify_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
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

// A number that is not an integer and a lone surrogate escape are refused by
// DecodeCapsuleJSON, or decoded and then reported by Verify under the stated
// code (#1044; the same cases run in Python, TypeScript and Rust).
func TestNonIntegerNumbersAndLoneSurrogatesAreRefused(t *testing.T) {
	for _, c := range []struct{ name, value, code string }{
		{"nan", `NaN`, "float_in_digest_field"},
		{"infinity", `Infinity`, "float_in_digest_field"},
		{"negative-infinity", `-Infinity`, "float_in_digest_field"},
		{"fraction", `1.5`, "float_in_digest_field"},
		{"exponent", `1e2`, "float_in_digest_field"},
		{"lone-high-surrogate", `"\ud800"`, "capsule_id_uncomputable"},
		{"lone-low-surrogate", `"\udc00"`, "capsule_id_uncomputable"},
	} {
		t.Run(c.name, func(t *testing.T) {
			text := []byte(`{"format_version":"4","canonicalization_id":"jcs","capsule_id":"sha256:` + strings.Repeat("0", 64) + `","model_attestation":{"k":` + c.value + `}}`)
			capsule, err := verify.DecodeCapsuleJSON(text)
			if err != nil {
				return
			}
			var codes []string
			for _, f := range verify.Verify(capsule, nil, nil).Findings {
				codes = append(codes, f.Code)
			}
			assert.Contains(t, codes, c.code)
		})
	}
}
