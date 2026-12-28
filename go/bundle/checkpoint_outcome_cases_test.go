// SPDX-License-Identifier: BSD-3-Clause
package bundle

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// outcomeCasesPath is the strict vector set, whose checkpoint_outcomes section
// the Python, Rust and TypeScript tests read too.
const outcomeCasesPath = "../../vectors/bundle/strict/vectors.json"

type outcomeCase struct {
	ID             string                 `json:"id"`
	CheckpointKeys *[]string              `json:"checkpoint_keys"`
	Bundle         map[string]interface{} `json:"bundle"`
	Expect         map[string]interface{} `json:"expect"`
}

type outcomeCases struct {
	Keys map[string]struct {
		LogID     string `json:"log_id"`
		Alg       int64  `json:"alg"`
		PublicKey string `json:"public_key_hex"`
	} `json:"keys"`
	Cases []outcomeCase `json:"cases"`
}

func loadOutcomeCases(t *testing.T) outcomeCases {
	t.Helper()
	data, err := os.ReadFile(outcomeCasesPath)
	require.NoError(t, err)
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var file struct {
		Outcomes outcomeCases `json:"checkpoint_outcomes"`
	}
	require.NoError(t, decoder.Decode(&file))
	cases := file.Outcomes
	require.NotEmpty(t, cases.Cases)
	return cases
}

// options gives a case's keys: nil for no key list, a non-nil slice, even an
// empty one, for a list.
func (cases outcomeCases) options(t *testing.T, c outcomeCase) Options {
	t.Helper()
	if c.CheckpointKeys == nil {
		return Options{}
	}
	trusted := []checkpoint.TrustedSigner{}
	for _, name := range *c.CheckpointKeys {
		key := cases.Keys[name]
		public, err := hex.DecodeString(key.PublicKey)
		require.NoError(t, err)
		trustedKey := checkpoint.TrustedKey{Kty: checkpoint.KeyTypeAKP, Alg: key.Alg, Pub: public}
		if key.Alg == checkpoint.AlgEdDSA || key.Alg == checkpoint.AlgEd25519 {
			trustedKey = checkpoint.TrustedKey{Kty: checkpoint.KeyTypeOKP, Crv: checkpoint.CurveEd25519, Pub: public}
		}
		signer, err := checkpoint.NewTrustedSigner(key.LogID, trustedKey, checkpoint.ProfileDefault)
		require.NoError(t, err)
		trusted = append(trusted, signer)
	}
	return Options{CheckpointKeys: trusted}
}

func claimShape(status string, findings []string) map[string]interface{} {
	out := []interface{}{}
	for _, finding := range findings {
		out = append(out, finding)
	}
	return map[string]interface{}{"status": status, "findings": out}
}

var notYetCheckpointedCases = []string{
	"stripped-signature-record-not-checkpointed",
	"selected-stripped-signature-record-not-checkpointed",
}

func TestCheckpointOutcomeCases(t *testing.T) {
	cases := loadOutcomeCases(t)
	for _, c := range cases.Cases {
		t.Run(c.ID, func(t *testing.T) {
			opts := cases.options(t, c)
			strict := VerifyStrict(c.Bundle, StrictOptions{Options: opts})
			got := map[string]interface{}{
				"verdict":               strict.Verdict,
				"interval_coverage":     claimShape(strict.IntervalCoverage.Status, strict.IntervalCoverage.Findings),
				"per_record_membership": claimShape(strict.PerRecordMembership.Status, strict.PerRecordMembership.Findings),
			}
			for _, claim := range strict.Claims {
				if claim.Name == "checkpoint" {
					got["checkpoint"] = claimShape(claim.Status, claim.Findings)
				}
			}
			if _, expected := c.Expect["plain"]; expected {
				plain := VerifyBundleWithOptions(c.Bundle, opts)
				got["plain"] = map[string]interface{}{
					"interval_coverage":     claimShape(plain.IntervalCoverage.Status, plain.IntervalCoverage.Findings),
					"per_record_membership": claimShape(plain.PerRecordMembership.Status, plain.PerRecordMembership.Findings),
				}
			}
			if _, expected := c.Expect["parent_witness"]; expected {
				require.NotNil(t, strict.ParentWitness)
				got["parent_witness"] = claimShape(strict.ParentWitness.Status, strict.ParentWitness.Findings)
			}
			assert.Equal(t, c.Expect, got)

			// A page accepts only a checkpoint it checked. One it could not
			// check is still shown, unless something else failed.
			page := VerifyBundleForPageWithOptions(c.Bundle, opts)
			// SAFETY: the committed case states its checkpoint claim as an object.
			checkpointClaim := c.Expect["checkpoint"].(map[string]interface{})
			switch {
			case checkpointClaim["status"] == "pass" && strict.Verdict != VerdictInvalid:
				assert.True(t, Verified(page))
				assert.True(t, Drawable(page))
			default:
				assert.False(t, Verified(page))
				// Records that only claim no log position leave the verdict
				// INVALID and are still drawn; only the case named here.
				assert.Equal(t, strict.Verdict != VerdictInvalid || slices.Contains(notYetCheckpointedCases, c.ID), Drawable(page))
			}
		})
	}
}
