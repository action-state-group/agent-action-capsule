// SPDX-License-Identifier: Apache-2.0

package evidencerequest_test

import (
	"encoding/hex"
	"encoding/json"
	"testing"

	er "github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// history-card-mldsa.json: history cards whose checkpoints are signed with
// Ed25519 (-8, -19), ML-DSA-65 (-49) or ML-DSA-87 (-50), written once by the
// Rust crate, checked under trusted keys per log.

type historyCardMLDSACorpus struct {
	Draft string            `json:"draft"`
	LogID string            `json:"log_id"`
	Keys  map[string]string `json:"keys"`
	Count int               `json:"count"`
	Cases []struct {
		ID      string          `json:"id"`
		Alg     int64           `json:"alg"`
		Card    json.RawMessage `json:"card"`
		Anchor  string          `json:"anchor"`
		Trusted []struct {
			LogID string `json:"log_id"`
			Key   string `json:"key"`
		} `json:"trusted"`
		LogKeys       []string `json:"log_keys"`
		Expect        *string  `json:"expect"`
		ExpectUnkeyed *string  `json:"expect_unkeyed"`
	} `json:"cases"`
}

func loadHistoryCardMLDSA(t *testing.T) historyCardMLDSACorpus {
	t.Helper()
	var c historyCardMLDSACorpus
	require.NoError(t, json.Unmarshal(readVector(t, "history-card-mldsa.json"), &c))
	require.Equal(t, "draft-mih-agent-evidence-request-03", c.Draft)
	require.Equal(t, c.Count, len(c.Cases))
	return c
}

func finding(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func TestHistoryCard2WithKeysVectors(t *testing.T) {
	c := loadHistoryCardMLDSA(t)
	algs := map[int64]bool{}
	invalid := map[string]bool{}
	for _, tc := range c.Cases {
		t.Run(tc.ID, func(t *testing.T) {
			card, err := er.DecodeJSON(tc.Card)
			require.NoError(t, err)
			keys := []er.TrustedKey{}
			for _, k := range tc.Trusted {
				pub, err := hex.DecodeString(c.Keys[k.Key])
				require.NoError(t, err)
				keys = append(keys, er.TrustedKey{LogID: k.LogID, PublicKey: pub})
			}
			assert.Equal(t, finding(tc.Expect), er.CheckHistoryCard2WithKeys(card, tc.Anchor, keys))
			// The Ed25519-only entry point keeps to EdDSA (-8) under 32-octet keys.
			if tc.LogKeys != nil {
				assert.Equal(t, finding(tc.ExpectUnkeyed), er.CheckHistoryCard2(card, tc.Anchor, tc.LogKeys))
			}
			if tc.Expect == nil {
				algs[tc.Alg] = true
			} else {
				invalid[tc.ID] = true
			}
		})
	}
	// -8, -19, -49 and -50 each verify, and the negative cases are present.
	assert.Equal(t, map[int64]bool{-8: true, -19: true, -49: true, -50: true}, algs)
	for _, name := range []string{"kid-swap", "kid-wrong-form", "crit", "wrong-key", "other-log-only", "no-keys", "changed-signature"} {
		assert.True(t, invalid["alg-49-"+name], name)
	}
	assert.True(t, invalid["alg-unknown-es256"])
	assert.True(t, invalid["alg-8-iss-not-text"] && invalid["alg-49-sub-not-text"])
	assert.True(t, invalid["alg-mldsa65-signature-under-mldsa87"])
}

// Every card of history-card-2.json gives the same finding under its Ed25519
// log keys, trusted for the log its checkpoints name, as under the unkeyed
// check.
func TestHistoryCard2WithKeysReadsTheCorpusAsTheUnkeyedCheckDoes(t *testing.T) {
	c := loadHistoryCard2(t)
	var keys []er.TrustedKey
	for _, k := range c.LogKeys {
		pub, err := hex.DecodeString(k)
		require.NoError(t, err)
		keys = append(keys, er.TrustedKey{LogID: "https://log.example", PublicKey: pub})
	}
	valid := 0
	for _, tc := range c.Cases {
		card, err := er.DecodeJSON(tc.Card)
		require.NoError(t, err)
		want := er.CheckHistoryCard2(card, tc.Anchor, c.LogKeys)
		assert.Equal(t, want, er.CheckHistoryCard2WithKeys(card, tc.Anchor, keys), tc.ID)
		if want == "" {
			valid++
		}
	}
	assert.Positive(t, valid)
}
