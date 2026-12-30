// SPDX-License-Identifier: BSD-3-Clause

package reanchor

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

type corpus struct {
	TrustedKeys []string `json:"trusted_keys"`
	Count       int      `json:"count"`
	Cases       []struct {
		Name           string `json:"name"`
		Capsule        string `json:"capsule"`
		CapsuleReceipt string `json:"capsule_receipt"`
		Statements     []struct {
			JSON    string `json:"json"`
			Receipt string `json:"receipt"`
		} `json:"statements"`
		Expected struct {
			OK   bool `json:"ok"`
			Hops []struct {
				Kind      string `json:"kind"`
				Digest    string `json:"digest"`
				DigestAlg string `json:"digest_alg"`
				Alg       int64  `json:"alg"`
			} `json:"hops"`
			Findings []struct {
				Code string `json:"code"`
				Hop  int    `json:"hop"`
			} `json:"findings"`
		} `json:"expected"`
	} `json:"cases"`
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

// vectors/pq-mldsa/reanchor: an Ed25519 receipt re-anchored under ML-DSA,
// and one break per way a hop can fail.
func TestReanchorVectors(t *testing.T) {
	testReanchorVectors(t, "pq-mldsa")
}

// vectors/cnsa-sha384/reanchor: SHA-384 Capsules and statements, a chain
// that crosses digest algorithms hop by hop, and typed-subject negatives.
func TestCNSAReanchorVectors(t *testing.T) {
	testReanchorVectors(t, "cnsa-sha384")
}

func testReanchorVectors(t *testing.T, set string) {
	data, err := os.ReadFile(filepath.Join("..", "..", "vectors", set, "reanchor", "vectors.json"))
	require.NoError(t, err)
	var c corpus
	require.NoError(t, json.Unmarshal(data, &c))
	require.Equal(t, c.Count, len(c.Cases))
	require.NotZero(t, c.Count)
	var trusted []cosekey.Key
	for _, encoded := range c.TrustedKeys {
		key, err := cosekey.Parse(mustHex(t, encoded))
		require.NoError(t, err)
		trusted = append(trusted, key)
	}
	for _, v := range c.Cases {
		t.Run(v.Name, func(t *testing.T) {
			chain := Chain{Capsule: []byte(v.Capsule), CapsuleReceipt: mustHex(t, v.CapsuleReceipt), Trusted: trusted}
			for _, s := range v.Statements {
				chain.Statements = append(chain.Statements, Statement{JSON: []byte(s.JSON), Receipt: mustHex(t, s.Receipt)})
			}
			result := Verify(chain)
			assert.Equal(t, v.Expected.OK, result.OK)
			require.Len(t, result.Hops, len(v.Expected.Hops))
			for i, hop := range v.Expected.Hops {
				assert.Equal(t, hop.Kind, result.Hops[i].Kind)
				assert.Equal(t, hop.Digest, result.Hops[i].Digest)
				assert.Equal(t, hop.Alg, result.Hops[i].Alg)
				if hop.DigestAlg != "" {
					assert.Equal(t, hop.DigestAlg, result.Hops[i].DigestAlg)
				}
			}
			require.Len(t, result.Findings, len(v.Expected.Findings), "%v", result.Findings)
			for i, finding := range v.Expected.Findings {
				assert.Equal(t, finding.Code, result.Findings[i].Code)
				assert.Equal(t, finding.Hop, result.Findings[i].Hop)
			}
		})
	}
}

// A receipt with alg -19 (Ed25519) is held to an OKP key, as -8 is.
func TestKeyFitsEd25519BesideEdDSA(t *testing.T) {
	okp := cosekey.Key{Kty: cosekey.KtyOKP, Crv: cosekey.CrvEd25519, Pub: make([]byte, 32)}
	akp := cosekey.Key{Kty: cosekey.KtyAKP, Alg: cosekey.AlgMLDSA65}
	for _, alg := range []int64{cosekey.AlgEdDSA, cosekey.AlgEd25519} {
		if !keyFits(okp, alg) || keyFits(akp, alg) {
			t.Fatalf("alg %d must fit an OKP key and not an AKP key", alg)
		}
	}
}

// The text-kid positive case with the original receipt's key swapped: a
// receipt whose kid is not a thumbprint is tried under each fitting trusted
// key, so a wrong key fails with receipt_invalid and a wrong key placed
// before the right one still verifies.
func TestOriginalReceiptTextKidUnderTrustedKeys(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "vectors", "pq-mldsa", "reanchor", "vectors.json"))
	require.NoError(t, err)
	var c corpus
	require.NoError(t, json.Unmarshal(data, &c))
	var trusted []cosekey.Key
	for _, encoded := range c.TrustedKeys {
		key, err := cosekey.Parse(mustHex(t, encoded))
		require.NoError(t, err)
		trusted = append(trusted, key)
	}
	var edIndex = -1
	for i, key := range trusted {
		if key.Kty == cosekey.KtyOKP {
			edIndex = i
		}
	}
	require.GreaterOrEqual(t, edIndex, 0)
	wrong := cosekey.Key{Kty: cosekey.KtyOKP, Crv: cosekey.CrvEd25519, Pub: make([]byte, 32)}
	wrong.Pub[0] = 1

	for _, v := range c.Cases {
		if v.Name != "pos-original-receipt-text-kid" {
			continue
		}
		chain := Chain{Capsule: []byte(v.Capsule), CapsuleReceipt: mustHex(t, v.CapsuleReceipt)}
		for _, s := range v.Statements {
			chain.Statements = append(chain.Statements, Statement{JSON: []byte(s.JSON), Receipt: mustHex(t, s.Receipt)})
		}
		replaced := append([]cosekey.Key(nil), trusted...)
		replaced[edIndex] = wrong
		chain.Trusted = replaced
		result := Verify(chain)
		require.False(t, result.OK)
		require.Len(t, result.Findings, 1)
		assert.Equal(t, CodeReceiptInvalid, result.Findings[0].Code)
		assert.Equal(t, 1, result.Findings[0].Hop)

		chain.Trusted = append([]cosekey.Key{wrong}, trusted...)
		assert.True(t, Verify(chain).OK, "a wrong key before the right one must not stop the search")
		return
	}
	t.Fatal("pos-original-receipt-text-kid not in the corpus")
}

// issued_at is an RFC 3339 date-time in UTC (draft -08, Cross-algorithm
// re-anchoring). The statement carries no receipt, so one whose issued_at is
// accepted stops at the receipt instead.
func TestStatementIssuedAtIsAUTCTime(t *testing.T) {
	for issuedAt, want := range map[interface{}]string{
		"2029-06-01T00:00:00Z":          CodeReceiptMalformed,
		"2029-06-01t00:00:00.25z":       CodeReceiptMalformed,
		"2029-06-01T00:00:00+00:00":     CodeReceiptMalformed,
		"2029-06-01T00:00:00-00:00":     CodeReceiptMalformed,
		"2029-06-01T02:00:00+02:00":     CodeStatementMalformed,
		"2029-06-01T00:00:00":           CodeStatementMalformed,
		"2029-06-01":                    CodeStatementMalformed,
		"2029-02-30T00:00:00Z":          CodeStatementMalformed,
		"2029-06-01T00:00:00Z and more": CodeStatementMalformed,
		"x":                             CodeStatementMalformed,
		"":                              CodeStatementMalformed,
		1875000000:                      CodeStatementMalformed,
		nil:                             CodeStatementMalformed,
	} {
		text, err := json.Marshal(map[string]interface{}{
			"issuer": "reanchorer.example", "issued_at": issuedAt,
			"subject": map[string]string{"type": CapsuleType, "digest_alg": "SHA-256", "digest": "00"},
		})
		require.NoError(t, err)
		result := Verify(Chain{Statements: []Statement{{JSON: text}}})
		assert.False(t, result.OK)
		require.Len(t, result.Findings, 1)
		assert.Equal(t, want, result.Findings[0].Code, "issued_at %v: %s", issuedAt, result.Findings[0].Detail)
	}
}

// A Capsule whose capsule_id recomputes but that fails verification ends the
// chain at the Capsule, and the detail names the check that failed.
func TestCapsuleMustPassVerification(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "vectors", "pq-mldsa", "reanchor", "vectors.json"))
	require.NoError(t, err)
	var c corpus
	require.NoError(t, json.Unmarshal(data, &c))
	var capsule map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(c.Cases[0].Capsule), &capsule))
	verifyText := func() Finding {
		text, err := json.Marshal(capsule)
		require.NoError(t, err)
		result := Verify(Chain{Capsule: text})
		assert.False(t, result.OK)
		assert.Empty(t, result.Hops)
		require.Len(t, result.Findings, 1)
		return result.Findings[0]
	}
	assert.Equal(t, CodeReceiptMalformed, verifyText().Code, "the unchanged Capsule passes and stops at its absent receipt")

	delete(capsule, "timestamp")
	id, err := canonical.ComputeCapsuleID(capsule)
	require.NoError(t, err)
	capsule["capsule_id"] = id
	finding := verifyText()
	assert.Equal(t, CodeCapsuleMalformed, finding.Code)
	assert.Equal(t, "the Capsule fails verification: missing_required_field", finding.Detail)
}

// A statement is one JSON value that names each member once: a repeated
// member or anything after the value is refused, whatever a decoder that
// keeps the last member would read.
func TestStatementTextIsOneStrictJSONValue(t *testing.T) {
	const text = `{"issued_at":"2029-06-01T00:00:00Z","issuer":"reanchorer.example","subject":{"digest":"00","digest_alg":"SHA-256","type":"agent-action-capsule"}}`
	for statement, want := range map[string]string{
		text:                           CodeReceiptMalformed,
		text + "}":                     CodeStatementMalformed,
		text + "]":                     CodeStatementMalformed,
		`{"issued_at":"x",` + text[1:]: CodeStatementMalformed,
	} {
		result := Verify(Chain{Statements: []Statement{{JSON: []byte(statement)}}})
		assert.False(t, result.OK)
		require.Len(t, result.Findings, 1)
		assert.Equal(t, want, result.Findings[0].Code, "%s: %s", statement, result.Findings[0].Detail)
	}
}
