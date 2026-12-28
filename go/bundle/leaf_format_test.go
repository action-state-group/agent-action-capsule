// SPDX-License-Identifier: BSD-3-Clause

package bundle

import (
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/action-state-group/checkpointed-local-log/go/store/memory"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// leafBundle is a Bundle over five entries of a log in format: from the third
// entry on, a leaf's MMR position is not its seq. from 0 selects records
// without a range.
func leafBundle(t *testing.T, format mmr.LeafFormat, from uint64) map[string]interface{} {
	t.Helper()
	store := memory.New()
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	records, parent := newRecords(), ""
	for i := range 5 {
		record := producerCapsule(t, fmt.Sprintf("r%d", i), capsuleOptions{parent: parent})
		records.put(t, record, true)
		parent = cid(record)
		value, err := hex.DecodeString(parent)
		require.NoError(t, err)
		_, err = store.Append(t.Context(), cll.AppendInput{Value: value, AppendedAt: producedAt})
		require.NoError(t, err)
	}
	signer, err := checkpoint.NewEd25519Signer(logKey)
	require.NoError(t, err)
	config := checkpoint.DefaultRunnerConfig(producerLogID)
	config.Cadence.CadenceEntries, config.LeafFormat = 1, format
	runner, err := checkpoint.NewRunner(config, store, signer)
	require.NoError(t, err)
	_, err = runner.RunOnce(t.Context(), producedAt)
	require.NoError(t, err)
	// The closure stops at the interval: a record below it cannot be carried.
	depth := 4
	if from > 0 {
		depth = 5 - int(from)
	}
	bundle, err := BuildEvidenceBundle(t.Context(), ProofSourceFromCLL(store, records),
		BuildOptions{Root: parent, IntervalFrom: from, NoRange: from == 0, ClosureDepth: &depth})
	require.NoError(t, err)
	return roundTrip(t, bundle)
}

func leafCertificate(bundle map[string]interface{}) map[string]interface{} {
	// SAFETY: the Bundles passed here come from BuildEvidenceBundle, whose completeness_certificate is an object.
	return bundle["completeness_certificate"].(map[string]interface{})
}

func loggedUnderCheckpoint(bundle map[string]interface{}) int {
	logged := 0
	for _, id := range carriedIDs(bundle) {
		if RecordLoggedUnderCheckpoint(bundle, id) != nil {
			logged++
		}
	}
	return logged
}

func TestLeafFormat(t *testing.T) {
	const newLeaf, oldLeaf = mmr.LeafFormatMMR01, mmr.LeafFormatCLL02
	for mode, from := range map[string]uint64{"whole log": 1, "suffix": 2, "producer selected": 0} {
		interval := "pass"
		if from == 0 {
			interval = "withheld"
		}
		for _, format := range []mmr.LeafFormat{newLeaf, oldLeaf} {
			t.Run(fmt.Sprintf("%s/%s", mode, format), func(t *testing.T) {
				bundle := leafBundle(t, format, from)
				if format == newLeaf {
					assert.Equal(t, string(newLeaf), leafCertificate(bundle)["leaf"])
				} else {
					assert.NotContains(t, leafCertificate(bundle), "leaf")
				}
				assert.Equal(t, "pass", claimStatus(t, bundle, "per_record_membership"))
				assert.Equal(t, interval, claimStatus(t, bundle, "interval_coverage"))
				assert.Equal(t, len(carriedIDs(bundle)), loggedUnderCheckpoint(bundle))

				other := map[mmr.LeafFormat]mmr.LeafFormat{newLeaf: oldLeaf, oldLeaf: newLeaf}[format]
				leafCertificate(bundle)["leaf"] = string(other)
				assert.Equal(t, "fail", claimStatus(t, bundle, "per_record_membership"), "the other leaf")
				assert.Zero(t, loggedUnderCheckpoint(bundle))

				for _, value := range []interface{}{nil, "", "MMR-PROFILE-01", "cll-03", true, []interface{}{string(newLeaf)}, map[string]interface{}{}} {
					leafCertificate(bundle)["leaf"] = value
					result := VerifyStrict(bundle, StrictOptions{})
					assert.Equal(t, &ClaimResult{Status: "fail", Findings: []string{leafFormatInvalid}}, result.Claim("per_record_membership"), "%v", value)
					if from == 0 {
						assert.Equal(t, "withheld", result.Claim("interval_coverage").Status)
					} else {
						assert.Equal(t, &ClaimResult{Status: "fail", Findings: []string{leafFormatInvalid}}, result.Claim("interval_coverage"), "%v", value)
					}
					assert.Zero(t, loggedUnderCheckpoint(bundle))
				}

				// Without the member the leaf is the older one.
				delete(leafCertificate(bundle), "leaf")
				want := map[mmr.LeafFormat]string{newLeaf: "fail", oldLeaf: "pass"}[format]
				assert.Equal(t, want, claimStatus(t, bundle, "per_record_membership"))
			})
		}
	}
}

func TestVerifyHexInclusionTakesLowercaseHexOnly(t *testing.T) {
	value := strings.Repeat("ab", 32)
	tree, err := mmr.New(nil)
	require.NoError(t, err)
	appendBundleLeaf(t, tree, value)
	root, err := tree.Root()
	require.NoError(t, err)
	proof, err := tree.InclusionProofAt(0, tree.Size())
	require.NoError(t, err)
	assert.True(t, mmr.VerifyHexInclusionWithLeafFormat(mmr.LeafFormatCLL02, root, 1, 0, value, proof))
	for _, identity := range []string{strings.ToUpper(value), value[:62], value + "ab", "zz" + value[2:], ""} {
		assert.False(t, mmr.VerifyHexInclusionWithLeafFormat(mmr.LeafFormatCLL02, root, 1, 0, identity, proof), identity)
	}
}
