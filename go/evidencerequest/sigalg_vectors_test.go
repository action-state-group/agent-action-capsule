// SPDX-License-Identifier: Apache-2.0

package evidencerequest_test

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	er "github.com/action-state-group/agent-action-capsule/go/evidencerequest"
)

type sigAlgKey struct {
	Label      string `json:"label"`
	Alg        string `json:"alg"`
	COSEKeyHex string `json:"cose_key_hex"`
	KeyID      string `json:"key_id"`
}

type sigAlgVector struct {
	ID           string         `json:"id"`
	Kind         string         `json:"kind"`
	Object       map[string]any `json:"object"`
	SigningInput string         `json:"signing_input"`
	AcceptedKeys []string       `json:"accepted_keys"`
	Expect       struct {
		Result string  `json:"result"`
		Alg    *string `json:"alg"`
	} `json:"expect"`
}

// labelSigner signs as the vectors' key of label does: seed = SHA-256 of
// "aac-pq-vectors/" + label, ML-DSA signatures deterministic.
type labelSigner struct {
	alg, label string
}

func (s labelSigner) Sign(_ context.Context, message []byte) ([]byte, error) {
	seed := sha256.Sum256([]byte("aac-pq-vectors/" + s.label))
	if s.alg == er.AlgEd25519 {
		return ed25519.Sign(ed25519.NewKeyFromSeed(seed[:]), message), nil
	}
	params := mldsa.MLDSA65()
	if s.alg == er.AlgMLDSA87 {
		params = mldsa.MLDSA87()
	}
	key, err := mldsa.NewPrivateKey(params, seed[:])
	if err != nil {
		return nil, err
	}
	return key.SignDeterministic(message, nil)
}

// TestSignatureAlgorithmVectors runs signature-algorithms.json (ER -05
// "Signature Algorithms"): each object verifies, fails, or is unverified
// under the accepted keys, its signing input is the corpus's, and every
// verified object is reproduced byte for byte by SignObject.
func TestSignatureAlgorithmVectors(t *testing.T) {
	var corpus struct {
		Draft string               `json:"draft"`
		Keys  map[string]sigAlgKey `json:"keys"`
		Count int                  `json:"count"`
		Cases []sigAlgVector       `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(readVector(t, "signature-algorithms.json"), &corpus))
	assert.Equal(t, "draft-mih-agent-evidence-request-05", corpus.Draft)
	require.Len(t, corpus.Cases, corpus.Count)

	keys := map[string]cosekey.Key{}
	for name, k := range corpus.Keys {
		raw, err := hex.DecodeString(k.COSEKeyHex)
		require.NoError(t, err, name)
		key, err := cosekey.Parse(raw)
		require.NoError(t, err, name)
		assert.Equal(t, k.KeyID, er.KeyIdentifier(key), "%s: key_id is the key identifier -05 defines", name)
		keys[name] = key
	}

	results := map[string]int{}
	for _, v := range corpus.Cases {
		t.Run(v.ID, func(t *testing.T) {
			kind := er.ObjectKind(v.Kind)
			body, err := er.SigningInput(kind, v.Object)
			require.NoError(t, err)
			assert.Equal(t, v.SigningInput, string(body))

			accepted := make([]cosekey.Key, 0, len(v.AcceptedKeys))
			for _, name := range v.AcceptedKeys {
				accepted = append(accepted, keys[name])
			}
			alg, err := er.VerifyObject(kind, v.Object, accepted)
			results[v.Expect.Result]++
			switch v.Expect.Result {
			case "verified":
				require.NoError(t, err)
				require.NotNil(t, v.Expect.Alg)
				assert.Equal(t, *v.Expect.Alg, alg)
			case "failed":
				assert.ErrorIs(t, err, er.ErrInvalid)
				assert.NotErrorIs(t, err, er.ErrUnresolved)
			case "unverified":
				assert.ErrorIs(t, err, er.ErrUnresolved)
			default:
				t.Fatalf("unknown result %q", v.Expect.Result)
			}
			if v.Expect.Result != "verified" {
				return
			}
			label := ""
			for _, k := range corpus.Keys {
				if k.KeyID == v.Object[map[er.ObjectKind]string{er.KindEnvelope: "responder", er.KindRefusal: "key_id",
					er.KindCommitment: "responder", er.KindStatement: "key_id"}[kind]] {
					label = k.Label
				}
			}
			require.NotEmpty(t, label)
			signed, err := er.SignObject(context.Background(), kind, v.Object, labelSigner{alg, label})
			require.NoError(t, err)
			assert.Equal(t, v.Object["sig"], signed["sig"], "SignObject reproduces the vector's signature")
		})
	}
	// The corpus has each result at least once.
	for _, result := range []string{"verified", "failed", "unverified"} {
		assert.Positive(t, results[result], result)
	}
}

// The existing Ed25519-only reply readers are untouched by -05: an ML-DSA
// refusal is not a reply they verify, and they do not panic on one.
func TestEd25519ReadersRejectMLDSARefusal(t *testing.T) {
	var corpus struct {
		Cases []sigAlgVector `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(readVector(t, "signature-algorithms.json"), &corpus))
	for _, v := range corpus.Cases {
		if v.ID != "pos-refusal-ml-dsa-65" {
			continue
		}
		octets, err := json.Marshal(v.Object)
		require.NoError(t, err)
		reply, err := er.ParseReply(er.Message{Octets: octets, MediaType: er.MediaTypeJSON})
		require.NoError(t, err)
		assert.ErrorIs(t, reply.Refusal.Verify(), er.ErrInvalid)
		assert.False(t, er.CheckRefusal(er.Message{Octets: octets, MediaType: er.MediaTypeJSON}).SignatureValid)
		return
	}
	t.Fatal("pos-refusal-ml-dsa-65 is missing")
}

// SignObject refuses what no verifier reads: an unknown alg, a key member
// not of the key identifier form, and a signature of the wrong length.
func TestSignObjectRefusesMalformed(t *testing.T) {
	ctx := context.Background()
	base := map[string]any{"request_digest": er.Digest([]byte("r")), "reason": er.ReasonNoSuchSubject,
		"issued_at": "2026-12-21T00:00:00Z", "key_id": er.Digest([]byte("k")), "alg": er.AlgMLDSA65}
	with := func(name string, value any) map[string]any {
		out := map[string]any{}
		for k, v := range base {
			out[k] = v
		}
		out[name] = value
		return out
	}
	for name, fields := range map[string]map[string]any{
		"unknown alg":    with("alg", "ML-DSA-44"),
		"alg not text":   with("alg", 49),
		"key_id not hex": with("key_id", "K"),
	} {
		_, err := er.SignObject(ctx, er.KindRefusal, fields, labelSigner{er.AlgMLDSA65, "producer/ml-dsa-65"})
		assert.ErrorIs(t, err, er.ErrInvalid, name)
	}
	// An Ed25519 signature under alg ML-DSA-65.
	_, err := er.SignObject(ctx, er.KindRefusal, base, labelSigner{er.AlgEd25519, "producer/ed25519"})
	assert.ErrorIs(t, err, er.ErrInvalid)
	_, err = er.SignObject(ctx, er.ObjectKind("receipt"), base, labelSigner{er.AlgMLDSA65, "producer/ml-dsa-65"})
	assert.ErrorIs(t, err, er.ErrInvalid)
}
