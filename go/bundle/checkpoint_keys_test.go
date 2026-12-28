// SPDX-License-Identifier: BSD-3-Clause
package bundle

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/action-state-group/checkpointed-local-log/go/store/memory"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/action-state-group/agent-action-capsule/go/witness"
)

// mldsaLog signs the log's checkpoint with ML-DSA and returns its signer as a
// verifier trusts it.
func mldsaLog(t *testing.T, params mldsa.Parameters, seed byte, logID string, leaves []string, records RecordSource) (ProofSource, checkpoint.TrustedSigner) {
	t.Helper()
	raw := make([]byte, mldsa.PrivateKeySize)
	raw[0] = seed
	private, err := mldsa.NewPrivateKey(params, raw)
	require.NoError(t, err)
	signer, err := checkpoint.NewMLDSASigner(private, checkpoint.ProfileDefault)
	require.NoError(t, err)
	store := memory.New()
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	indexBundleLeaves(t, store, leaves, producedAt)
	config := checkpoint.DefaultRunnerConfig(logID)
	config.Cadence.CadenceEntries = 1
	runner, err := checkpoint.NewRunner(config, store, signer)
	require.NoError(t, err)
	_, err = runner.RunOnce(t.Context(), producedAt)
	require.NoError(t, err)
	trusted, err := signer.TrustedSigner(logID)
	require.NoError(t, err)
	return ProofSourceFromCLL(store, records), trusted
}

func TestMLDSACheckpointNeedsItsTrustedKey(t *testing.T) {
	for name, params := range map[string]mldsa.Parameters{"ML-DSA-65": mldsa.MLDSA65(), "ML-DSA-87": mldsa.MLDSA87()} {
		t.Run(name, func(t *testing.T) {
			_, caps, records := testChain(t)
			leaves := make([]string, len(caps))
			for i, capsule := range caps {
				// SAFETY: testChain's capsules carry capsule_id as a string.
				leaves[i] = capsule["capsule_id"].(string)
			}
			source, trusted := mldsaLog(t, params, 1, producerLogID, leaves, records)
			_, otherKey := mldsaLog(t, params, 2, producerLogID, leaves, records)
			_, otherLog := mldsaLog(t, params, 1, "another-log", leaves, records)

			options := BuildOptions{Root: cid(caps[2]), IntervalFrom: 1}
			_, err := BuildEvidenceBundle(t.Context(), source, options)
			requireRefusal(t, err, "the checkpoint does not verify")
			for _, wrong := range [][]checkpoint.TrustedSigner{{}, {otherKey}, {otherLog}} {
				options.CheckpointKeys = wrong
				_, err = BuildEvidenceBundle(t.Context(), source, options)
				requireRefusal(t, err, "the checkpoint does not verify")
			}
			options.CheckpointKeys = []checkpoint.TrustedSigner{otherKey, trusted}
			built, err := BuildEvidenceBundle(t.Context(), source, options)
			require.NoError(t, err)
			built = roundTrip(t, built)

			keys := Options{CheckpointKeys: []checkpoint.TrustedSigner{trusted}}
			assert.Equal(t, VerdictValid, VerifyStrict(built, StrictOptions{Options: keys}).Verdict)
			assert.Equal(t, "pass", VerifyBundleWithOptions(built, keys).PerRecordMembership.Status)
			claim, signed, _ := VerifyCheckpointWithKeys(built, keys.CheckpointKeys)
			assert.Equal(t, "pass", claim.Status)
			require.NotNil(t, signed)
			assert.NotNil(t, RecordLoggedUnderCheckpointWithKeys(built, cid(caps[0]), keys.CheckpointKeys))
			assert.Nil(t, RecordLoggedUnderCheckpoint(built, cid(caps[0])))

			for _, wrong := range [][]checkpoint.TrustedSigner{nil, {}, {otherKey}, {otherLog}} {
				opts := Options{CheckpointKeys: wrong}
				assert.Equal(t, VerdictIncomplete, VerifyStrict(built, StrictOptions{Options: opts}).Verdict)
				plain := VerifyBundleWithOptions(built, opts)
				assert.Equal(t, []string{"checkpoint_unverified"}, plain.PerRecordMembership.Findings)
			}
		})
	}
}

// An explicit empty list trusts nothing, an Ed25519 checkpoint's own kid
// included; no list keeps accepting it.
func TestEmptyCheckpointKeysTrustNothing(t *testing.T) {
	source, caps, _ := testChain(t)
	built, err := BuildEvidenceBundle(t.Context(), source, BuildOptions{Root: cid(caps[2]), IntervalFrom: 1})
	require.NoError(t, err)
	empty := Options{CheckpointKeys: []checkpoint.TrustedSigner{}}
	assert.Equal(t, VerdictValid, strictVerdictOf(built))
	assert.Equal(t, VerdictIncomplete, VerifyStrict(built, StrictOptions{Options: empty}).Verdict)
	assert.Equal(t, []string{"checkpoint_unverified"}, VerifyBundleWithOptions(built, empty).PerRecordMembership.Findings)
}

func TestCheckpointKeysReachParentWitnessCheckpoints(t *testing.T) {
	_, caps, records := testChain(t)
	// SAFETY: testChain's capsules carry capsule_id as a string.
	leaves := []string{caps[0]["capsule_id"].(string)}
	source, trusted := mldsaLog(t, mldsa.MLDSA65(), 1, producerLogID, leaves, records)
	cose, err := source.Checkpoint(t.Context())
	require.NoError(t, err)
	keys := []checkpoint.TrustedSigner{trusted}
	signed, err := witness.ParseSignedCheckpointWithKeys(cose, keys)
	require.NoError(t, err)
	// The members beside the checkpoint are well formed, so a verifier without
	// the key has nothing to reject; the parent log_id names no log it signed.
	stated := map[string]interface{}{
		"checkpoint":  map[string]interface{}{"cose": strictB64URL.EncodeToString(cose)},
		"log_id":      "another-log",
		"entry_index": jsonInteger(0),
		"inclusion_proof": map[string]interface{}{
			"v": jsonInteger(1), "kind": "inclusion", "leaf_index": jsonInteger(0), "size": jsonInteger(signed.MMRSize),
			"witness": []interface{}{}, "peaks_left": []interface{}{}, "peaks_right": []interface{}{},
		},
		"consistency_proof": map[string]interface{}{
			"v": jsonInteger(1), "kind": "consistency", "old_size": jsonInteger(signed.MMRSize), "new_size": jsonInteger(signed.MMRSize),
			"old_peaks": []interface{}{}, "witness": []interface{}{}, "new_peaks": []interface{}{},
		},
	}
	block := map[string]interface{}{
		"log_id": signed.LogID, "size": jsonInteger(signed.MMRSize), "salt": "s", "index": jsonInteger(0),
		"path": []interface{}{}, "parent": stated,
	}
	assert.Equal(t, []string{"checkpoint_unverified"},
		VerifyParentLogWitness(block, &signed, cose, witness.Directory{}).Findings)
	// With the key the parent checkpoint verifies and the next check is reached.
	assert.Equal(t, []string{"parent_witness_parent_log_id_mismatch"},
		VerifyParentLogWitnessWithKeys(block, &signed, cose, witness.Directory{}, keys).Findings)

	block["earlier"] = stated
	assert.Equal(t, []string{"checkpoint_unverified"},
		VerifyParentLogWitness(block, &signed, cose, witness.Directory{}).Findings)
	assert.Equal(t, []string{"parent_witness_earlier_checkpoint_not_this_log"},
		VerifyParentLogWitnessWithKeys(block, &signed, cose, witness.Directory{}, keys).Findings)
}

func TestCheckpointKeysReachComposedMembers(t *testing.T) {
	var carrying int
	for name, c := range composedCases(t) {
		container, _ := cloneCase(t, c)
		before := verifyBlock(t, container, Options{})
		after := verifyBlock(t, container, Options{CheckpointKeys: []checkpoint.TrustedSigner{}})
		for i, member := range before.Members {
			if member.Bundle == nil || member.Bundle.PerRecordMembership.Status != "pass" ||
				len(member.Bundle.PerRecordMembership.Findings) != 0 {
				continue
			}
			carrying++
			// An empty list covers no checkpoint, so the member's was not
			// checked.
			assert.Equal(t, ClaimResult{Status: "withheld", Findings: []string{"checkpoint_unverified"}}, after.Members[i].Bundle.PerRecordMembership, name)
		}
	}
	require.NotZero(t, carrying, "no composed vector has a member with a signed checkpoint")
}

// fixturePath is the ML-DSA checkpoint Bundles the TypeScript and Rust tests
// read too: neither of their CLL releases signs ML-DSA. UPDATE_FIXTURES=1
// rewrites it.
const fixturePath = "testdata/checkpoint_keys.json"

type keyFixture struct {
	Name      string                 `json:"name"`
	LogID     string                 `json:"log_id"`
	PublicKey string                 `json:"public_key"`
	OtherKey  string                 `json:"other_key"`
	Bundle    map[string]interface{} `json:"bundle"`
	// ParentCOSE is a checkpoint of the log "another-log" under the same key.
	ParentCOSE string `json:"parent_cose"`
	// Composed is a composed/v1 block joining, on same_key, a member whose
	// root record is unsigned and an empty-history member: both sides are
	// keys their checkpoints' signer.
	Composed map[string]interface{} `json:"composed"`
	// Earlier is a parent-log-witness "earlier" block: the Bundle's log at
	// one entry, and the consistency proof to its checkpoint.
	Earlier map[string]interface{} `json:"earlier"`
}

// earlierBlock checkpoints the log at its first entry under the same key.
func earlierBlock(t *testing.T, params mldsa.Parameters, leaves []string, records RecordSource) map[string]interface{} {
	t.Helper()
	source, _ := mldsaLog(t, params, 1, producerLogID, leaves[:1], records)
	cose, err := source.Checkpoint(t.Context())
	require.NoError(t, err)
	tree, err := mmr.New(nil)
	require.NoError(t, err)
	for _, leaf := range leaves {
		appendBundleLeaf(t, tree, leaf)
	}
	first, err := checkpoint.ParseRecord(cose)
	require.NoError(t, err)
	proof, err := tree.ConsistencyProof(first.MMRSize, tree.Size())
	require.NoError(t, err)
	hexList := func(values [][]byte) []interface{} {
		out := make([]interface{}, len(values))
		for i, value := range values {
			out[i] = hex.EncodeToString(value)
		}
		return out
	}
	witnesses := make([]interface{}, len(proof.Witness))
	for i, path := range proof.Witness {
		witnesses[i] = hexList(path)
	}
	wire := map[string]interface{}{
		"v": proof.V, "kind": proof.Kind, "old_size": proof.OldSize, "new_size": proof.NewSize,
		"old_peaks": hexList(proof.OldPeaks), "new_peaks": hexList(proof.NewPeaks), "witness": witnesses,
	}
	return map[string]interface{}{
		"checkpoint": map[string]interface{}{"cose": strictB64URL.EncodeToString(cose)}, "consistency_proof": wire,
	}
}

// unsignedChain is testChain's records with no producer envelope.
func unsignedChain(t *testing.T) ([]string, *testRecords) {
	t.Helper()
	_, caps, _ := testChain(t)
	records := newRecords()
	leaves := make([]string, len(caps))
	for i, capsule := range caps {
		records.put(t, capsule, false)
		leaves[i] = cid(capsule)
	}
	return leaves, records
}

func composedFixture(t *testing.T, params mldsa.Parameters) map[string]interface{} {
	t.Helper()
	leaves, records := unsignedChain(t)
	source, trusted := mldsaLog(t, params, 1, producerLogID, leaves, records)
	built, err := BuildEvidenceBundle(t.Context(), source, BuildOptions{
		Root: leaves[2], IntervalFrom: 1, CheckpointKeys: []checkpoint.TrustedSigner{trusted},
	})
	require.NoError(t, err)
	// SAFETY: BuildEvidenceBundle states checkpoint as an object.
	stated := built["checkpoint"].(map[string]interface{})
	empty := map[string]interface{}{
		"bundle_kind": built["bundle_kind"], "bundle_version": "2", "records": []interface{}{},
		"completeness": map[string]interface{}{"records_mode": "complete", "payloads_mode": "none"},
		"checkpoint": map[string]interface{}{
			"cose": stated["cose"], "log_id": stated["log_id"], "mmr_size": stated["mmr_size"], "root": stated["root"],
		},
	}
	member := func(id string, body map[string]interface{}) interface{} {
		digest, err := BundleDigest(body)
		require.NoError(t, err)
		request := sha256.Sum256([]byte(id))
		return map[string]interface{}{
			"id": id, "observer": "obs", "outcome": "artifact", "bundle": body,
			"request_digest": hex.EncodeToString(request[:]), "digest": digest,
		}
	}
	block := map[string]interface{}{
		"observers": []interface{}{map[string]interface{}{"id": "obs", "role": "responder", "custody_domain": "a.example"}},
		"members":   []interface{}{member("a", built), member("b", empty)},
		"joins": []interface{}{map[string]interface{}{
			"members": []interface{}{"a", "b"}, "basis": "same_key", "state": "one_sided",
		}},
		"composed_digest": strings.Repeat("0", 64),
	}
	block["composed_digest"], err = ComposedDigest(block)
	require.NoError(t, err)
	return block
}

func TestCheckpointKeysFixture(t *testing.T) {
	if os.Getenv("UPDATE_FIXTURES") != "" {
		var out []keyFixture
		for _, c := range []struct {
			name   string
			params mldsa.Parameters
		}{{"ML-DSA-65", mldsa.MLDSA65()}, {"ML-DSA-87", mldsa.MLDSA87()}} {
			_, caps, records := testChain(t)
			leaves := make([]string, len(caps))
			for i, capsule := range caps {
				// SAFETY: testChain's capsules carry capsule_id as a string.
				leaves[i] = capsule["capsule_id"].(string)
			}
			source, trusted := mldsaLog(t, c.params, 1, producerLogID, leaves, records)
			_, other := mldsaLog(t, c.params, 2, producerLogID, leaves, records)
			built, err := BuildEvidenceBundle(t.Context(), source, BuildOptions{
				Root: cid(caps[2]), IntervalFrom: 1, CheckpointKeys: []checkpoint.TrustedSigner{trusted},
			})
			require.NoError(t, err)
			parent, _ := mldsaLog(t, c.params, 1, "another-log", leaves, records)
			parentCOSE, err := parent.Checkpoint(t.Context())
			require.NoError(t, err)
			out = append(out, keyFixture{
				Name: c.name, LogID: producerLogID, PublicKey: hex.EncodeToString(trusted.PublicKey()),
				OtherKey: hex.EncodeToString(other.PublicKey()), Bundle: built,
				ParentCOSE: strictB64URL.EncodeToString(parentCOSE), Composed: composedFixture(t, c.params),
				Earlier: earlierBlock(t, c.params, leaves, records),
			})
		}
		raw, err := json.MarshalIndent(out, "", "  ")
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(fixturePath, append(raw, '\n'), 0o644))
	}
	raw, err := os.ReadFile(fixturePath)
	require.NoError(t, err)
	var fixtures []keyFixture
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	require.NoError(t, decoder.Decode(&fixtures))
	require.Len(t, fixtures, 2)
	for _, f := range fixtures {
		alg := map[string]int64{"ML-DSA-65": checkpoint.AlgMLDSA65, "ML-DSA-87": checkpoint.AlgMLDSA87}[f.Name]
		public, err := hex.DecodeString(f.PublicKey)
		require.NoError(t, err)
		trusted, err := checkpoint.NewTrustedSigner(f.LogID, checkpoint.TrustedKey{Kty: checkpoint.KeyTypeAKP, Alg: alg, Pub: public}, checkpoint.ProfileDefault)
		require.NoError(t, err)
		keys := Options{CheckpointKeys: []checkpoint.TrustedSigner{trusted}}
		assert.Equal(t, VerdictValid, VerifyStrict(f.Bundle, StrictOptions{Options: keys}).Verdict, f.Name)
		assert.Equal(t, VerdictIncomplete, VerifyStrict(f.Bundle, StrictOptions{}).Verdict, f.Name)

		join := VerifyComposed(f.Composed, keys).Joins[0]
		assert.Equal(t, "one_sided", join.Derived, f.Name)
		assert.Equal(t, []KeySource{{"a", KeySourceLogCheckpoint}, {"b", KeySourceLogCheckpoint}}, join.KeySources, f.Name)
		unkeyed := VerifyComposed(f.Composed, Options{}).Joins[0]
		assert.Equal(t, "not_derivable", unkeyed.Result, f.Name)

		// Through VerifyStrict, the parent checkpoint needs the key bound to
		// its own log.
		parent, err := checkpoint.NewTrustedSigner("another-log", checkpoint.TrustedKey{Kty: checkpoint.KeyTypeAKP, Alg: alg, Pub: public}, checkpoint.ProfileDefault)
		require.NoError(t, err)
		bundle := withParentWitness(t, f)
		childOnly := VerifyStrict(bundle, StrictOptions{Options: keys}).ParentWitness
		assert.Equal(t, []string{"checkpoint_unverified"}, childOnly.Findings, f.Name)
		both := Options{CheckpointKeys: []checkpoint.TrustedSigner{trusted, parent}}
		reached := VerifyStrict(bundle, StrictOptions{Options: both}).ParentWitness
		assert.Equal(t, []string{"parent_witness_entry_not_included"}, reached.Findings, f.Name)
	}
}

// withParentWitness is the fixture's Bundle with a parent-log-witness block
// whose parent checkpoint is ParentCOSE; its inclusion proof is empty.
func withParentWitness(t *testing.T, f keyFixture) map[string]interface{} {
	t.Helper()
	bundle := roundTrip(t, f.Bundle)
	// SAFETY: the fixture Bundle is built by BuildEvidenceBundle, whose checkpoint is an object.
	stated := bundle["checkpoint"].(map[string]interface{})
	cose, err := strictB64URL.DecodeString(f.ParentCOSE)
	require.NoError(t, err)
	record, err := checkpoint.ParseRecord(cose)
	require.NoError(t, err)
	bundle["extensions"] = map[string]interface{}{ParentLogWitnessKind: map[string]interface{}{
		"log_id": stated["log_id"], "size": jsonInteger(1), "salt": "s", "index": jsonInteger(0), "path": []interface{}{},
		"earlier": f.Earlier,
		"parent": map[string]interface{}{
			"log_id": "another-log", "checkpoint": map[string]interface{}{"cose": f.ParentCOSE},
			"entry_index": jsonInteger(0),
			"inclusion_proof": map[string]interface{}{
				"v": jsonInteger(1), "kind": "inclusion", "size": jsonInteger(record.MMRSize), "leaf_index": jsonInteger(0),
				"witness": []interface{}{}, "peaks_left": []interface{}{}, "peaks_right": []interface{}{},
			},
		},
	}}
	return bundle
}
