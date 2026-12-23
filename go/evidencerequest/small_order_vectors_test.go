// SPDX-License-Identifier: Apache-2.0

package evidencerequest_test

import (
	"encoding/json"
	"testing"

	er "github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// #322: vectors/evidence-request/refusal-small-order-key.json.
func TestSmallOrderKeyRefusalVectors(t *testing.T) {
	var corpus struct {
		Count int `json:"count"`
		Cases []struct {
			ID      string          `json:"id"`
			Refusal json.RawMessage `json:"refusal"`
			Expect  struct {
				Signature string `json:"signature"`
			} `json:"expect"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(readVector(t, "refusal-small-order-key.json"), &corpus))
	require.Equal(t, 3, corpus.Count)
	require.Len(t, corpus.Cases, 3)
	for _, c := range corpus.Cases {
		t.Run(c.ID, func(t *testing.T) {
			check := er.CheckRefusal(er.Message{Octets: c.Refusal, MediaType: er.MediaTypeJSON})
			assert.Equal(t, c.Expect.Signature == "valid", check.SignatureValid)
		})
	}
}
