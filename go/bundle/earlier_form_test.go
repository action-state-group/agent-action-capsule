// SPDX-License-Identifier: BSD-3-Clause

package bundle

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type earlierFormClaim struct {
	Status   string   `json:"status"`
	Findings []string `json:"findings"`
}

// The shared cases for a checkpoint in the draft -01 claims form: it still
// passes, and what rests on it is labelled.
func TestEarlierFormCheckpointCases(t *testing.T) {
	data, err := os.ReadFile("../../vectors/bundle/verifier-batch/vectors.json")
	require.NoError(t, err)
	var file struct {
		Cases struct {
			Range []struct {
				ID     string                      `json:"id"`
				Bundle map[string]interface{}      `json:"bundle"`
				Expect map[string]earlierFormClaim `json:"expect"`
			} `json:"range"`
			History []struct {
				ID     string                 `json:"id"`
				Bundle map[string]interface{} `json:"bundle"`
				Expect struct {
					Status string          `json:"status"`
					Anchor []string        `json:"anchor_checkpoint"`
					Joins  [][]interface{} `json:"joins"`
				} `json:"expect"`
			} `json:"history"`
		} `json:"earlier_form_checkpoint"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	require.NoError(t, decoder.Decode(&file))
	require.NotEmpty(t, file.Cases.Range)
	require.NotEmpty(t, file.Cases.History)
	claim := func(c ClaimResult) earlierFormClaim { return earlierFormClaim{c.Status, c.Findings} }
	for _, c := range file.Cases.Range {
		t.Run(c.ID, func(t *testing.T) {
			plain := VerifyBundle(c.Bundle)
			assert.Equal(t, c.Expect["interval_coverage"], claim(plain.IntervalCoverage))
			assert.Equal(t, c.Expect["per_record_membership"], claim(plain.PerRecordMembership))
			strict := VerifyStrict(c.Bundle, StrictOptions{})
			assert.NotEqual(t, VerdictInvalid, strict.Verdict)
			for _, named := range strict.Claims {
				if named.Name == "checkpoint" {
					assert.Equal(t, c.Expect["strict_checkpoint"], claim(named.ClaimResult))
				}
			}
		})
	}
	for _, c := range file.Cases.History {
		t.Run(c.ID, func(t *testing.T) {
			var composed *ComposedResult
			for _, extension := range VerifyBundle(c.Bundle).Extensions {
				if extension.Kind == ComposedKind {
					composed = extension.Composed
				}
			}
			require.NotNil(t, composed)
			assert.Equal(t, c.Expect.Status, composed.Status, composed.Findings)
			var anchors []string
			for _, member := range composed.Members {
				if member.History != nil {
					anchors = append(anchors, member.History.AnchorCheckpoint)
				}
			}
			assert.Equal(t, c.Expect.Anchor, anchors)
			require.Len(t, composed.Joins, len(c.Expect.Joins))
			for i, join := range composed.Joins {
				findings := []interface{}{}
				for _, f := range join.Findings {
					findings = append(findings, f)
				}
				assert.Equal(t, c.Expect.Joins[i], []interface{}{join.Result, findings})
			}
		})
	}
}
