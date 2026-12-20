// SPDX-License-Identifier: BSD-3-Clause
package canonical_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// encodingCase is one case of vectors/json-encoding/cases.json.
type encodingCase struct {
	ID     string `json:"id"`
	Accept bool   `json:"accept"`
	Class  string `json:"class"`
	Hex    string `json:"hex"`
}

func encodingCases(t *testing.T) []encodingCase {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "vectors", "json-encoding", "cases.json"))
	require.NoError(t, err)
	var doc struct {
		Cases []encodingCase `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(data, &doc))
	require.Len(t, doc.Cases, 15)
	return doc.Cases
}

// vectors/json-encoding/: CheckJSONText refuses text that is not UTF-8, and
// encoding/json refuses a leading byte order mark, UTF-16 and UTF-32 (U+FEFF
// and NUL are not JSON), so every refused case fails one of the two and every
// accepted case passes both (#1043).
func TestJSONEncodingVectors(t *testing.T) {
	for _, c := range encodingCases(t) {
		t.Run(c.ID, func(t *testing.T) {
			data, err := hex.DecodeString(c.Hex)
			require.NoError(t, err)
			checkErr := canonical.CheckJSONText(data)
			var v interface{}
			decodeErr := json.Unmarshal(data, &v)
			if c.Accept {
				assert.NoError(t, checkErr)
				assert.NoError(t, decodeErr)
				return
			}
			assert.True(t, checkErr != nil || decodeErr != nil, "read as JSON text")
			if c.Class == "invalid_utf8" {
				assert.Error(t, checkErr)
			}
		})
	}
}
