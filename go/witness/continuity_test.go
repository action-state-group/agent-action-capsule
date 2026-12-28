// SPDX-License-Identifier: BSD-3-Clause

package witness

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"
)

func TestVerifyReceiptsReportsContinuity(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	protected, payload := []byte{0xa0}, []byte("claims")
	statement, err := deterministicEncoding.Marshal(cbor.Tag{Number: 18, Content: []interface{}{
		protected, map[interface{}]interface{}{}, payload, []byte("signature"),
	}})
	require.NoError(t, err)
	digest := sha256.Sum256(sigStructure(protected, payload))
	directory := DirectoryFromValue([]interface{}{map[string]interface{}{"endpoint": "https://w.example",
		"key_ids": []interface{}{hex.EncodeToString(public)}}})

	read := func(prevSize uint64, continuity interface{}) Continuity {
		signed := SignedCheckpoint{LogID: "log", MMRSize: 3, PrevSize: prevSize}
		checkpointDigest := CheckpointDigest(signed)
		leaf := sha256.Sum256(checkpointDigest[:])
		receipt := buildReceipt(t, leaf[:], receiptSpec{alg: algEdDSA, vds: 1, key: private, continuity: continuity})
		record := map[string]interface{}{"ts_url": "https://w.example", "entry_hash": hex.EncodeToString(leaf[:]),
			"receipt_b64": base64.StdEncoding.EncodeToString(receipt), "leaf_index": 0, "tree_size": 2}
		status, findings, results := VerifyReceipts([]interface{}{record}, &signed, statement, directory)
		// Every one of these Receipts still passes.
		require.Equal(t, StatusPass, status, "%v %v", findings, results)
		encoded, err := json.Marshal(results[0])
		require.NoError(t, err)
		require.NotContains(t, string(encoded), "ontinuity")
		return results[0].Continuity
	}
	claim := func(status int) interface{} { return []interface{}{status, digest[:]} }

	require.Equal(t, ContinuityChecked, read(1, claim(1)))
	require.Equal(t, ContinuityNotAsserted, read(1, nil), "registered only")
	require.Equal(t, ContinuityFirstCheckpoint, read(0, claim(0)))
	require.Equal(t, ContinuityChecked, read(0, claim(1)))
	require.Equal(t, ContinuityNotAsserted, read(0, nil))
	require.Equal(t, ContinuityNotAsserted, read(1, claim(0)), "status 0 for a grown log")
	require.Equal(t, ContinuityNotAsserted, read(1, claim(2)))
	require.Equal(t, ContinuityNotAsserted, read(1, []interface{}{1, make([]byte, 32)}), "another checkpoint")
	require.Equal(t, ContinuityNotAsserted, read(1, "yes"))

	// A claim in the unsigned header is nobody's assertion.
	leaf := []byte("leaf")
	var tag cbor.Tag
	require.NoError(t, cbor.Unmarshal(buildReceipt(t, leaf, receiptSpec{alg: algEdDSA, vds: 1, key: private}), &tag))
	// SAFETY: buildReceipt builds a COSE_Sign1 array whose second element, the unprotected header, is a map.
	tag.Content.([]interface{})[1].(map[interface{}]interface{})[int64(labelContinuity)] = claim(1)
	unsigned, err := deterministicEncoding.Marshal(tag)
	require.NoError(t, err)
	checked, err := VerifyCOSEReceipt(unsigned, leaf, public)
	require.NoError(t, err)
	require.Nil(t, checked.Continuity)

	// A status outside 0 and 1 is malformed, and the claim is not serialized.
	for status, want := range map[int]bool{1: true, 2: false} {
		checked, err = VerifyCOSEReceipt(buildReceipt(t, leaf, receiptSpec{alg: algEdDSA, vds: 1, key: private, continuity: claim(status)}), leaf, public)
		require.NoError(t, err)
		require.Equal(t, want, checked.Continuity != nil, "status %d", status)
		encoded, err := json.Marshal(checked)
		require.NoError(t, err)
		require.NotContains(t, string(encoded), "ontinuity")
	}

	// A witness the reader has no directory row for asserts nothing to it.
	signed := SignedCheckpoint{LogID: "log", MMRSize: 3, PrevSize: 1}
	checkpointDigest := CheckpointDigest(signed)
	entry := sha256.Sum256(checkpointDigest[:])
	record := map[string]interface{}{"ts_url": "https://other.example", "entry_hash": hex.EncodeToString(entry[:]), "leaf_index": 0, "tree_size": 2,
		"receipt_b64": base64.StdEncoding.EncodeToString(buildReceipt(t, entry[:], receiptSpec{alg: algEdDSA, vds: 1, key: private, continuity: claim(1)}))}
	gotStatus, _, results := VerifyReceipts([]interface{}{record}, &signed, statement, directory)
	require.Equal(t, StatusWithheld, gotStatus)
	require.Equal(t, ContinuityNotAsserted, results[0].Continuity)
}
