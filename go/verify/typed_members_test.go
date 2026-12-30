// SPDX-License-Identifier: BSD-3-Clause

package verify_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/action-state-group/agent-action-capsule/go/registries"
	"github.com/action-state-group/agent-action-capsule/go/verify"
)

// The corpus test compares codes. These cases also name the member at fault,
// in the same words in every implementation.
func TestFieldTypeVectorDetails(t *testing.T) {
	regs, err := registries.Load(filepath.Join("..", "..", "spec", "REGISTRY.md"))
	require.NoError(t, err)
	dirs, err := filepath.Glob(filepath.Join("..", "..", "vectors", "capsule", "neg-field-*"))
	require.NoError(t, err)
	require.NotEmpty(t, dirs)
	for _, dir := range dirs {
		t.Run(filepath.Base(dir), func(t *testing.T) {
			input, err := os.ReadFile(filepath.Join(dir, "input.json"))
			require.NoError(t, err)
			data, err := os.ReadFile(filepath.Join(dir, "expected.json"))
			require.NoError(t, err)
			var expected struct {
				Findings []struct{ Code, Detail string }
			}
			require.NoError(t, json.Unmarshal(data, &expected))
			var want, got []string
			for _, f := range expected.Findings {
				if isFieldTypeCode(f.Code) {
					want = append(want, f.Detail)
				}
			}
			for _, f := range verify.Verify(decodeCapsuleVector(t, input), nil, regs).Findings {
				if isFieldTypeCode(f.Code) {
					got = append(got, f.Detail)
				}
			}
			require.NotEmpty(t, want)
			require.Equal(t, want, got)
		})
	}
}

func isFieldTypeCode(code string) bool {
	return strings.HasPrefix(code, "field_not_") || strings.HasSuffix(code, "_not_string") ||
		code == "reference_log_coordinates_malformed"
}
