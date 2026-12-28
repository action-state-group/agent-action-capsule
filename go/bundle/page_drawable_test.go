// SPDX-License-Identifier: BSD-3-Clause

package bundle

import (
	"crypto"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/envelope"
	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A page shows a Bundle whose only shortfall is a checkpoint nobody checked,
// signed or not, and verifies neither.
func TestDrawableShowsAnUncheckedCheckpoint(t *testing.T) {
	cases := loadOutcomeCases(t)
	byID := map[string]outcomeCase{}
	for _, c := range cases.Cases {
		byID[c.ID] = c
	}
	unsigned := func(id string) map[string]interface{} {
		value := roundTrip(t, byID[id].Bundle)
		// SAFETY: each committed outcome case states checkpoint as an object.
		delete(value["checkpoint"].(map[string]interface{}), "cose")
		return value
	}
	for _, c := range []struct {
		name   string
		bundle interface{}
	}{
		{"uncovered range", byID["ml-dsa-no-key-list"].Bundle},
		{"uncovered producer selection", byID["selected-ml-dsa-no-key"].Bundle},
		{"unsigned range", unsigned("eddsa-no-key-list")},
		{"unsigned producer selection", unsigned("selected-ml-dsa-no-key")},
		{"unsigned range, a record not yet checkpointed", byID["stripped-signature-record-not-checkpointed"].Bundle},
		{"unsigned selection, a record not yet checkpointed",
			byID["selected-stripped-signature-record-not-checkpointed"].Bundle},
	} {
		page := VerifyBundleForPage(c.bundle)
		assert.True(t, Drawable(page), c.name)
		assert.False(t, Verified(page), c.name)
	}
	// The page keeps the finding that names the record whose proof fails.
	broken := byID["stripped-signature-bad-proof"].Bundle
	page := VerifyBundleForPage(broken)
	assert.False(t, Drawable(page))
	assert.Equal(t, VerifyStrict(broken, StrictOptions{}).PerRecordMembership, page.PerRecordMembership)

	// Something else failing shows nothing.
	forged := roundTrip(t, byID["ml-dsa-no-key-list"].Bundle)
	// SAFETY: the committed ml-dsa-no-key-list Bundle's records are objects.
	record := forged["records"].([]interface{})[0].(map[string]interface{})
	// SAFETY: the committed record carries signature as a string.
	signature := record["signature"].(string)
	record["signature"] = signature[:len(signature)-8] + strings.Repeat("0", 8)
	assert.Equal(t, VerdictInvalid, VerifyStrict(forged, StrictOptions{}).Verdict)
	assert.False(t, Drawable(VerifyBundleForPage(forged)))
	assert.False(t, Drawable(VerifyBundleForPage(byID["ml-dsa-no-key-bad-proof"].Bundle)))
	assert.False(t, Drawable(VerifyBundleForPage(byID["selected-ml-dsa-no-key-bad-proof"].Bundle)))

	// A record outside the certificate fails membership as "unbound", which a
	// checked checkpoint's page tolerates; an unchecked one's does not.
	unbound := roundTrip(t, byID["eddsa-empty-key-list"].Bundle)
	data, err := os.ReadFile("../../vectors/bundle/strict/vectors.json")
	require.NoError(t, err)
	var strictVectors struct {
		Cases []struct {
			ID     string                 `json:"id"`
			Bundle map[string]interface{} `json:"bundle"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(data, &strictVectors))
	for _, v := range strictVectors.Cases {
		if v.ID == "pos-signed-whole-log" {
			// SAFETY: both committed Bundles carry records as an array.
			unbound["records"] = append(unbound["records"].([]interface{}), v.Bundle["records"].([]interface{})[0])
		}
	}
	options := Options{CheckpointKeys: []checkpoint.TrustedSigner{}}
	assert.Equal(t, VerdictInvalid, VerifyStrict(unbound, StrictOptions{Options: options}).Verdict)
	assert.False(t, Drawable(VerifyBundleForPageWithOptions(unbound, options)))
}

// Neither signature can be checked: the record's names a key nobody gave the
// page. It reads "not checked", and the record is still shown (#1066).
func TestDrawableShowsARecordWhoseKeyIsMissing(t *testing.T) {
	signer := newMLDSASigner(t, envelope.COSEAlgorithmMLDSA65, 1)
	signed := signer.record(t, "a", crypto.SHA256)
	body := map[string]interface{}{}
	for name, value := range signed {
		if name != "signature" && name != "key_id" {
			body[name] = value
		}
	}
	records := newRecords()
	records.put(t, body, false)
	built, err := BuildEvidenceBundle(t.Context(), makeLog(t, ids(body), records, -1), BuildOptions{Root: cid(body), IntervalFrom: 1})
	require.NoError(t, err)
	// Neither member is part of the capsule ID, so the proofs still hold.
	record := built["records"].([]interface{})[0].(map[string]interface{})
	record["signature"], record["key_id"] = signed["signature"], signed["key_id"]

	options := Options{CheckpointKeys: []checkpoint.TrustedSigner{}}
	strict := VerifyStrict(built, StrictOptions{Options: options})
	assert.Equal(t, VerdictIncomplete, strict.Verdict)
	require.Len(t, strict.Records, 1)
	assert.Equal(t, envelope.Unchecked, strict.Records[0].Signature)
	page := VerifyBundleForPageWithOptions(built, options)
	assert.False(t, Verified(page))
	assert.True(t, Drawable(page))
}
