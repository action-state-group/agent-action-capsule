// SPDX-License-Identifier: BSD-3-Clause

package bundle_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/action-state-group/agent-action-capsule/go/envelope"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every case of vectors/bundle/record-keys/ is read as it states. The
// countersignature stamps are not checked: this module verifies no
// countersign/v1 entry.
func TestRecordKeysVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "bundle", "record-keys", "vectors.json"))
	require.NoError(t, err)
	var corpus struct {
		Count int
		Cases []struct {
			ID         string
			Bundle     json.RawMessage
			CallerKeys []string `json:"caller_keys"`
			Expect     struct {
				ProducerSignature string `json:"producer_signature"`
				KeySource         string `json:"key_source"`
				MalformedBlock    bool   `json:"malformed_block"`
				// Stated instead for a Bundle of several records.
				Records []struct {
					ProducerSignature string `json:"producer_signature"`
					KeySource         string `json:"key_source"`
				}
				Ignored           []struct {
					Index  int
					Reason string
				}
			}
			Without string `json:"producer_signature_without_kind"`
		}
	}
	require.NoError(t, json.Unmarshal(raw, &corpus))
	require.Len(t, corpus.Cases, corpus.Count)
	require.NotZero(t, corpus.Count)
	verdicts := map[string]string{"verified": envelope.Authored, "not checked": envelope.Unchecked, "does not verify": envelope.Invalid}

	for _, c := range corpus.Cases {
		t.Run(c.ID, func(t *testing.T) {
			var caller []cosekey.Key
			for _, text := range c.CallerKeys {
				data, err := hex.DecodeString(text)
				require.NoError(t, err)
				key, err := cosekey.Parse(data)
				require.NoError(t, err)
				caller = append(caller, key)
			}
			var value map[string]interface{}
			decoder := json.NewDecoder(bytes.NewReader(c.Bundle))
			decoder.UseNumber()
			require.NoError(t, decoder.Decode(&value))
			opts := bundle.StrictOptions{Options: bundle.Options{CandidateKeys: caller}}
			result := bundle.VerifyStrict(value, opts)
			wantRecords := c.Expect.Records
			if wantRecords == nil {
				wantRecords = append(wantRecords, struct {
					ProducerSignature string `json:"producer_signature"`
					KeySource         string `json:"key_source"`
				}{c.Expect.ProducerSignature, c.Expect.KeySource})
			}
			require.Len(t, result.Records, len(wantRecords))
			for i, record := range result.Records {
				assert.Equal(t, verdicts[wantRecords[i].ProducerSignature], record.Signature, record.Messages)
				assert.Equal(t, wantRecords[i].KeySource, record.KeySource)
			}
			for _, extension := range result.Extensions {
				if extension.Kind == bundle.RecordKeysKind {
					want := "interpreted"
					if c.Expect.MalformedBlock {
						want = "uninterpreted"
					}
					assert.Equal(t, want, extension.Status)
				}
			}

			var got []bundle.IgnoredKey
			malformed := false
			if result.RecordKeys != nil {
				got, malformed = result.RecordKeys.Ignored, result.RecordKeys.MalformedBlock
			}
			var want []bundle.IgnoredKey
			for _, ig := range c.Expect.Ignored {
				want = append(want, bundle.IgnoredKey{Index: ig.Index, Reason: ig.Reason})
			}
			assert.Equal(t, want, got)
			assert.Equal(t, c.Expect.MalformedBlock, malformed)

			// The block changes no claim but the signatures claim.
			if blocks, ok := value["extensions"].(map[string]interface{}); ok {
				delete(blocks, bundle.RecordKeysKind)
			}
			without := bundle.VerifyStrict(value, opts)
			for _, record := range without.Records {
				assert.Equal(t, verdicts[c.Without], record.Signature)
			}
			assert.Nil(t, without.RecordKeys)
		})
	}
}
