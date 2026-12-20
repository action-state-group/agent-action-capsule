// SPDX-License-Identifier: Apache-2.0

package witness

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// vectors/json-encoding/: the reader takes a JSON text as UTF-8 with no byte
// order mark and refuses invalid UTF-8 inside a string instead of repairing it
// to U+FFFD (#1044).
func TestJSONEncodingVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "json-encoding", "cases.json"))
	require.NoError(t, err)
	var doc struct {
		Cases []struct {
			ID     string `json:"id"`
			Accept bool   `json:"accept"`
			Hex    string `json:"hex"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(raw, &doc))
	require.Len(t, doc.Cases, 15)
	for _, c := range doc.Cases {
		t.Run(c.ID, func(t *testing.T) {
			data, err := hex.DecodeString(c.Hex)
			require.NoError(t, err)
			value, err := decodeJSON(data)
			_, directoryErr := ParseDirectory(data)
			assert.Equal(t, c.Accept, err == nil)
			assert.Equal(t, c.Accept, directoryErr == nil)
			if c.Accept {
				assert.NotNil(t, value)
			}
		})
	}
}
