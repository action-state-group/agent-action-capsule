// SPDX-License-Identifier: Apache-2.0

package evidencerequest_test

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	er "github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// record-payload.json and checkpoint-forms.json: whole record_payload/1
// replies, checked by VerifyRecordPayloadReply (profile §6.2.1, §6.2.3).
func TestRecordPayloadVectors(t *testing.T) {
	for _, name := range []string{"record-payload.json", "checkpoint-forms.json"} {
		var corpus struct {
			Count int `json:"count"`
			Cases []struct {
				ID     string `json:"id"`
				Inputs struct {
					Request    vectorMessage    `json:"request"`
					Reply      vectorMessage    `json:"reply"`
					Responder  string           `json:"responder"`
					LogKeys    []map[string]any `json:"log_keys"`
					Anchor     string           `json:"anchor"`
					HeldHeader json.RawMessage  `json:"held_header"`
				} `json:"inputs"`
				Expect struct {
					Outcome         string `json:"outcome"`
					PayloadHex      string `json:"payload_hex"`
					Reason          string `json:"reason"`
					Step            string `json:"step"`
					AnchorInclusion string `json:"anchor_inclusion"`
				} `json:"expect"`
			} `json:"cases"`
		}
		require.NoError(t, json.Unmarshal(readVector(t, name), &corpus))
		require.NotEmpty(t, corpus.Cases)
		require.Equal(t, corpus.Count, len(corpus.Cases))
		for _, c := range corpus.Cases {
			t.Run(c.ID, func(t *testing.T) {
				keys := []any{}
				for _, k := range c.Inputs.LogKeys {
					keys = append(keys, k)
				}
				trust, err := er.TrustPolicyFromPin(map[string]any{"log_keys": keys})
				require.NoError(t, err)
				payload, refusal, err := er.VerifyRecordPayloadReply(er.RecordPayloadCheck{
					Request: c.Inputs.Request.message(t), Responder: c.Inputs.Responder, Trust: trust,
					AnchorDigest: c.Inputs.Anchor, HeldHeader: c.Inputs.HeldHeader,
				}, c.Inputs.Reply.message(t))
				want := c.Expect
				switch want.Outcome {
				case "payload":
					require.NoError(t, err)
					require.Nil(t, refusal)
					require.NotNil(t, payload)
					assert.Equal(t, want.PayloadHex, hex.EncodeToString(payload))
				case "refusal":
					require.NoError(t, err)
					require.Nil(t, payload)
					require.NotNil(t, refusal)
					assert.Equal(t, want.Reason, refusal.Reason)
				case "invalid":
					require.ErrorIs(t, err, er.ErrInvalid)
					require.Nil(t, payload)
					require.Nil(t, refusal)
					assert.Equal(t, want.Step == "request", strings.Contains(err.Error(), "the request does not ask"), err)
					if want.AnchorInclusion == "" {
						assert.NotContains(t, err.Error(), "anchor_inclusion is")
					} else {
						assert.Contains(t, err.Error(), "anchor_inclusion is "+want.AnchorInclusion+": "+want.Step+":")
					}
				default:
					t.Fatalf("unknown outcome %q", want.Outcome)
				}
			})
		}
	}
}
