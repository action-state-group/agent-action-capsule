// SPDX-License-Identifier: BSD-3-Clause
package verify_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/verify"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The decoder refuses JSON text in which an object, at any depth, holds one
// member name twice. Python, TypeScript and Rust read the same cases.
func TestDecodeCapsuleJSONRefusesARepeatedMemberName(t *testing.T) {
	_, filename, _, ok := runtime.Caller(0)
	require.True(t, ok)
	data, err := os.ReadFile(filepath.Join(filepath.Dir(filename), "..", "..", "vectors", "cross-language", "duplicate-member-names.json"))
	require.NoError(t, err)
	var fixture struct {
		Cases []struct {
			ID     string `json:"id"`
			Accept bool   `json:"accept"`
			JSON   string `json:"json"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(data, &fixture))
	require.NotEmpty(t, fixture.Cases)
	for _, c := range fixture.Cases {
		value, err := verify.DecodeCapsuleJSON([]byte(c.JSON))
		if !c.Accept {
			assert.ErrorContains(t, err, "more than once", c.ID)
			continue
		}
		require.NoError(t, err, c.ID)
		written, err := json.Marshal(value)
		require.NoError(t, err, c.ID)
		assert.JSONEq(t, c.JSON, string(written), c.ID)
	}
}

func BenchmarkDecodeCapsuleJSON(b *testing.B) {
	_, filename, _, _ := runtime.Caller(0)
	data, err := os.ReadFile(filepath.Join(filepath.Dir(filename), "..", "..", "vectors", "capsule", "pos-v05-effect-inference-completion-host-served", "input.json"))
	if err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := verify.DecodeCapsuleJSON(data); err != nil {
			b.Fatal(err)
		}
	}
}
