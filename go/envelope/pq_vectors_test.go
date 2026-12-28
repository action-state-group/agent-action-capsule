// SPDX-License-Identifier: BSD-3-Clause

package envelope

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type pqEnvelopeCase struct {
	Name      string   `json:"name"`
	CapsuleID string   `json:"capsule_id"`
	DigestAlg string   `json:"digest_alg"`
	Envelope  string   `json:"envelope"`
	Keys      []string `json:"keys"`
	Expected  struct {
		OK           bool     `json:"ok"`
		FindingCodes []string `json:"finding_codes"`
		Alg          *int64   `json:"alg"`
		PublicKeyHex *string  `json:"public_key_hex"`
	} `json:"expected"`
}

// vectors/pq-mldsa/envelope: the ML-DSA algorithms, the CNSA 2.0 kid, and
// one negative per stage (draft-mih-scitt-agent-action-capsule-07).
func TestPQEnvelopeVectors(t *testing.T) {
	testEnvelopeVectors(t, "pq-mldsa")
}

// vectors/cnsa-sha384/envelope: a SHA-384 Capsule ID under its own content
// type, and the profile's negatives.
func TestCNSAEnvelopeVectors(t *testing.T) {
	testEnvelopeVectors(t, "cnsa-sha384")
}

func testEnvelopeVectors(t *testing.T, set string) {
	data, err := os.ReadFile(filepath.Join("..", "..", "vectors", set, "envelope", "vectors.json"))
	require.NoError(t, err)
	var corpus struct {
		Count int              `json:"count"`
		Cases []pqEnvelopeCase `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(data, &corpus))
	require.Equal(t, corpus.Count, len(corpus.Cases))
	require.NotZero(t, corpus.Count)
	for _, c := range corpus.Cases {
		t.Run(c.Name, func(t *testing.T) {
			var keys []cosekey.Key
			for _, encoded := range c.Keys {
				raw, err := hex.DecodeString(encoded)
				require.NoError(t, err)
				key, err := cosekey.Parse(raw)
				require.NoError(t, err)
				keys = append(keys, key)
			}
			envelopeBytes, err := hex.DecodeString(c.Envelope)
			require.NoError(t, err)
			digestAlg := c.DigestAlg
			if digestAlg == "" {
				digestAlg = canonical.DigestAlgSHA256
			}
			result := VerifyUnder(c.CapsuleID, digestAlg, envelopeBytes, keys)
			assert.Equal(t, c.Expected.OK, result.OK)
			codes := []string{}
			for _, finding := range result.Findings {
				codes = append(codes, finding.Code)
			}
			assert.Equal(t, c.Expected.FindingCodes, codes)
			if c.Expected.OK {
				assert.Equal(t, *c.Expected.Alg, result.Alg)
				assert.Equal(t, *c.Expected.PublicKeyHex, hex.EncodeToString(result.PublicKey))
			} else {
				assert.Nil(t, result.PublicKey)
			}
		})
	}
}

// Verify, which has no candidate keys, still verifies -8 and reports an
// ML-DSA envelope as unresolved rather than invalid.
func TestVerifyWithoutKeysLeavesMLDSAUnresolved(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "vectors", "pq-mldsa", "envelope", "vectors.json"))
	require.NoError(t, err)
	var corpus struct {
		Cases []pqEnvelopeCase `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(data, &corpus))
	for _, c := range corpus.Cases {
		envelopeBytes, err := hex.DecodeString(c.Envelope)
		require.NoError(t, err)
		switch c.Name {
		case "mldsa65-valid", "mldsa87-cnsa-valid":
			result := Verify(c.CapsuleID, envelopeBytes)
			require.Len(t, result.Findings, 1)
			assert.Equal(t, "envelope_key_unresolved", result.Findings[0].Code)
		case "ed25519-valid-with-keys":
			assert.True(t, Verify(c.CapsuleID, envelopeBytes).OK)
		}
	}
}

// vectors/pq-mldsa/record: the record-level verdict of every kid hash and
// key_id hash, as the other implementations grade it.
func TestPQRecordVectors(t *testing.T) {
	testRecordVectors(t, "pq-mldsa", 23)
}

// vectors/cnsa-sha384/record: the envelope is checked over the Capsule ID
// under the digest_alg the record declares, by the CNSA 2.0 profile's rules.
func TestCNSARecordVectors(t *testing.T) {
	testRecordVectors(t, "cnsa-sha384", 18)
}

func testRecordVectors(t *testing.T, set string, count int) {
	data, err := os.ReadFile(filepath.Join("..", "..", "vectors", set, "record", "vectors.json"))
	require.NoError(t, err)
	var corpus struct {
		Count int `json:"count"`
		Cases []struct {
			Name     string                 `json:"name"`
			Record   map[string]interface{} `json:"record"`
			Keys     []string               `json:"keys"`
			Expected struct {
				Verdict string `json:"verdict"`
			} `json:"expected"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(data, &corpus))
	require.Equal(t, count, corpus.Count)
	require.Len(t, corpus.Cases, corpus.Count)
	for _, c := range corpus.Cases {
		t.Run(c.Name, func(t *testing.T) {
			var keys []cosekey.Key
			for _, encoded := range c.Keys {
				raw, err := hex.DecodeString(encoded)
				require.NoError(t, err)
				key, err := cosekey.Parse(raw)
				require.NoError(t, err)
				keys = append(keys, key)
			}
			verdict, messages := VerifyRecordSignatureWithKeys(c.Record, keys)
			assert.Equal(t, c.Expected.Verdict, verdict, messages)
			_, authored := RecordSigner(c.Record, keys)
			assert.Equal(t, c.Expected.Verdict == Authored, authored)
		})
	}
}
