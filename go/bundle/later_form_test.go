// SPDX-License-Identifier: BSD-3-Clause

package bundle

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const laterFormV2 = "application/cll-checkpoint-v2"
const todaysForm = "application/cll-checkpoint+cbor"

var (
	laterFormKey      = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	laterFormWithheld = claimShape("withheld", []string{"checkpoint_unverified", findingLaterForm})
)

type laterFormEdit struct {
	contentType string
	payload     func(t *testing.T, claims []byte) []byte
	alter       bool
}

// resign signs a stated checkpoint's statement again, under this test's key.
func (e laterFormEdit) resign(t *testing.T, stated map[string]interface{}) { //nolint:antislop // a test edits the decoded Bundle
	t.Helper()
	// SAFETY: the committed cases state cose as a string.
	raw, err := strictB64URL.DecodeString(stated["cose"].(string))
	require.NoError(t, err)
	var tagged cbor.Tag
	require.NoError(t, cbor.Unmarshal(raw, &tagged))
	// SAFETY: a COSE_Sign1 is an array of four, its first and third bytes.
	parts := tagged.Content.([]interface{})
	var header map[int64]interface{}
	require.NoError(t, cbor.Unmarshal(parts[0].([]byte), &header))
	// SAFETY: CWT_Claims is a map whose issuer is text.
	issuer := header[15].(map[interface{}]interface{})[uint64(1)]
	header[1], header[3] = int64(-8), e.contentType
	header[4] = []byte(laterFormKey.Public().(ed25519.PublicKey)) // SAFETY: an Ed25519 private key has an Ed25519 public key
	// The draft -01 cases name another subject; a trusted key is for one log.
	header[15] = map[int64]interface{}{1: issuer, 2: issuer}
	canonical, err := cbor.CoreDetEncOptions().EncMode()
	require.NoError(t, err)
	protected, err := canonical.Marshal(header)
	require.NoError(t, err)
	claims := parts[2].([]byte) // SAFETY: see above
	if e.payload != nil {
		claims = e.payload(t, claims)
	}
	signed, err := canonical.Marshal([]interface{}{"Signature1", protected, []byte{}, claims})
	require.NoError(t, err)
	signature := ed25519.Sign(laterFormKey, signed)
	if e.alter {
		signature[0] ^= 1
	}
	statement, err := canonical.Marshal(cbor.Tag{Number: 18, Content: []interface{}{protected, parts[1], claims, signature}})
	require.NoError(t, err)
	stated["cose"] = strictB64URL.EncodeToString(statement)
	stated["key_id"] = hex.EncodeToString(laterFormKey.Public().(ed25519.PublicKey)) // SAFETY: as above
}

func laterFormKeys(t *testing.T, logIDs ...string) []checkpoint.TrustedSigner {
	t.Helper()
	trusted := []checkpoint.TrustedSigner{}
	for _, logID := range logIDs {
		signer, err := checkpoint.NewTrustedSigner(logID, checkpoint.TrustedKey{
			Kty: checkpoint.KeyTypeOKP, Crv: checkpoint.CurveEd25519,
			Pub: laterFormKey.Public().(ed25519.PublicKey), // SAFETY: as above
		}, checkpoint.ProfileDefault)
		require.NoError(t, err)
		trusted = append(trusted, signer)
	}
	return trusted
}

func outcomeBundle(t *testing.T, id string) map[string]interface{} { //nolint:antislop // a test edits the decoded Bundle
	t.Helper()
	cases := loadOutcomeCases(t).Cases
	i := slices.IndexFunc(cases, func(c outcomeCase) bool { return c.ID == id })
	require.GreaterOrEqual(t, i, 0, id)
	return cases[i].Bundle
}

func object(t *testing.T, value interface{}) map[string]interface{} { //nolint:antislop // a test edits the decoded Bundle
	t.Helper()
	out, ok := value.(map[string]interface{})
	require.True(t, ok)
	return out
}

// laterFormBundle is the named shared case with its checkpoint signed again as
// edit says. It skips on a released checkpointed-local-log without the outcome,
// which calls a later form malformed.
func laterFormBundle(t *testing.T, id string, edit laterFormEdit) map[string]interface{} { //nolint:antislop // a test edits the decoded Bundle
	t.Helper()
	needsLaterForm(t)
	bundle := outcomeBundle(t, id)
	edit.resign(t, object(t, bundle["checkpoint"]))
	return bundle
}

func needsLaterForm(t *testing.T) {
	t.Helper()
	probe := outcomeBundle(t, "eddsa-covering-key")
	laterFormEdit{contentType: laterFormV2}.resign(t, object(t, probe["checkpoint"]))
	// The library is asked itself: a fault in this package must not skip its tests.
	// SAFETY: resign states cose as a string.
	statement, err := strictB64URL.DecodeString(object(t, probe["checkpoint"])["cose"].(string))
	require.NoError(t, err)
	if checkpoint.StatementOutcome(statement, laterFormKeys(t, "log:strict-vectors")) != "later-form" {
		t.Skip("this checkpointed-local-log does not name later forms")
	}
}

func strictClaim(t *testing.T, result StrictResult, name string) map[string]interface{} { //nolint:antislop // claimShape's own type
	t.Helper()
	for _, claim := range result.Claims {
		if claim.Name == name {
			return claimShape(claim.Status, claim.Findings)
		}
	}
	t.Fatalf("no %s claim", name)
	return nil
}

func TestLaterFormIsWithheldWithItsOwnFinding(t *testing.T) {
	opts := Options{CheckpointKeys: laterFormKeys(t, "log:strict-vectors")}
	for name, payload := range map[string]func(*testing.T, []byte) []byte{
		"its own claims": nil,
		"no claims map":  func(*testing.T, []byte) []byte { return []byte{0} },
	} {
		t.Run(name, func(t *testing.T) {
			bundle := laterFormBundle(t, "eddsa-covering-key", laterFormEdit{contentType: laterFormV2, payload: payload})
			plain := VerifyBundleWithOptions(bundle, opts)
			assert.Equal(t, laterFormWithheld, claimShape(plain.IntervalCoverage.Status, plain.IntervalCoverage.Findings))
			assert.Equal(t, laterFormWithheld, claimShape(plain.PerRecordMembership.Status, plain.PerRecordMembership.Findings))

			strict := VerifyStrict(bundle, StrictOptions{Options: opts})
			assert.Equal(t, VerdictIncomplete, strict.Verdict)
			assert.Equal(t, claimShape("withheld", []string{findingLaterForm}), strictClaim(t, strict, "checkpoint"))
			assert.Equal(t, laterFormWithheld, strictClaim(t, strict, "interval_coverage"))
			assert.Equal(t, laterFormWithheld, strictClaim(t, strict, "per_record_membership"))
			assert.Equal(t, []string{"witness_receipt_absent"}, strict.Witnesses.Findings)

			// A page shows the records, as incomplete, and never as verified.
			page := VerifyBundleForPageWithOptions(bundle, opts)
			assert.False(t, Verified(page))
			assert.True(t, Drawable(page))
		})
	}
}

func parentBlock(t *testing.T, bundle map[string]interface{}) map[string]interface{} { //nolint:antislop // a test edits the decoded Bundle
	t.Helper()
	return object(t, object(t, bundle["extensions"])[ParentLogWitnessKind])
}

func TestLaterFormReceiptsAreWithheldUnlessOneIsNoReceiptAtAll(t *testing.T) {
	opts := StrictOptions{Options: Options{CheckpointKeys: laterFormKeys(t, "log:strict-vectors")}}
	bundle := laterFormBundle(t, "eddsa-covering-key", laterFormEdit{contentType: laterFormV2})
	receipt := map[string]interface{}{
		"ts_url": "https://witness.example", "entry_hash": "00", "receipt_b64": "AA==",
		"leaf_index": json.Number("0"), "tree_size": json.Number("1"),
	}
	for _, c := range []struct {
		receipts []interface{}
		verdict  string
		want     map[string]interface{}
	}{
		{[]interface{}{receipt}, VerdictIncomplete, laterFormWithheld},
		{
			[]interface{}{receipt, map[string]interface{}{"ts_url": "https://witness.example"}}, VerdictInvalid,
			claimShape("fail", []string{"witness_receipt_malformed:1"}),
		},
	} {
		object(t, bundle["checkpoint"])["witnesses"] = c.receipts
		strict := VerifyStrict(bundle, opts)
		assert.Equal(t, c.verdict, strict.Verdict)
		assert.Equal(t, c.want, claimShape(strict.Witnesses.Status, strict.Witnesses.Findings))
	}
}

func TestLaterFormParentBlockCanStillFail(t *testing.T) {
	needsLaterForm(t)
	opts := StrictOptions{Options: Options{CheckpointKeys: laterFormKeys(t, "log:strict-vectors", "log:parent")}}
	for finding, edit := range map[string]func(block map[string]interface{}){ //nolint:antislop // a test edits the decoded Bundle
		"parent_witness_path_malformed": func(b map[string]interface{}) { b["path"] = "no list" }, //nolint:antislop // as above
		"parent_witness_leaf_malformed": func(b map[string]interface{}) { b["salt"] = "" },        //nolint:antislop // as above
		"parent_witness_parent_checkpoint_malformed": func(b map[string]interface{}) { //nolint:antislop // as above
			object(t, b["parent"])["checkpoint"] = map[string]interface{}{"cose": "AA"}
		},
		"parent_witness_parent_checkpoint_signature_invalid": func(b map[string]interface{}) { //nolint:antislop // as above
			laterFormEdit{contentType: laterFormV2, alter: true}.resign(t, object(t, object(t, b["parent"])["checkpoint"]))
		},
		"parent_witness_entry_not_included": func(b map[string]interface{}) { object(t, b["parent"])["entry_index"] = true }, //nolint:antislop // as above
		"parent_witness_malformed":          nil,
	} {
		t.Run(finding, func(t *testing.T) {
			bundle := laterFormBundle(t, "parent-witness-covered", laterFormEdit{contentType: laterFormV2})
			if edit == nil {
				object(t, bundle["extensions"])[ParentLogWitnessKind] = []interface{}{}
			} else {
				edit(parentBlock(t, bundle))
			}
			strict := VerifyStrict(bundle, opts)
			assert.Equal(t, VerdictInvalid, strict.Verdict)
			require.NotNil(t, strict.ParentWitness)
			assert.Equal(t, claimShape("fail", []string{finding}), claimShape(strict.ParentWitness.Status, strict.ParentWitness.Findings))
		})
	}
}

func TestLaterFormParentCheckpointStillNamesAnEntryThatIsNoReceipt(t *testing.T) {
	needsLaterForm(t)
	shared := loadOutcomeCases(t).options(t, outcomeCase{CheckpointKeys: &[]string{"eddsa"}}).CheckpointKeys
	own := slices.Concat(shared, laterFormKeys(t, "log:strict-vectors"))
	both := slices.Concat(own, laterFormKeys(t, "log:parent"))
	for name, ownLater := range map[string]bool{"parent alone": false, "both": true} {
		t.Run(name, func(t *testing.T) {
			bundle := outcomeBundle(t, "parent-witness-covered")
			parent := object(t, parentBlock(t, bundle)["parent"])
			parent["witnesses"] = []interface{}{map[string]interface{}{"ts_url": "https://witness.example"}}
			// A parent checkpoint that is only not covered by a key is left as it is today.
			today := VerifyStrict(bundle, StrictOptions{Options: Options{CheckpointKeys: own}}).ParentWitness
			require.NotNil(t, today)
			assert.Equal(t, claimShape("withheld", []string{"checkpoint_unverified"}), claimShape(today.Status, today.Findings))
			edit := laterFormEdit{contentType: laterFormV2}
			edit.resign(t, object(t, parent["checkpoint"]))
			if !ownLater {
				edit.contentType = todaysForm
			}
			edit.resign(t, object(t, bundle["checkpoint"]))
			strict := VerifyStrict(bundle, StrictOptions{Options: Options{CheckpointKeys: both}})
			assert.Equal(t, VerdictInvalid, strict.Verdict)
			require.NotNil(t, strict.ParentWitness)
			assert.Equal(t, claimShape("fail", []string{"witness_receipt_malformed:0"}), claimShape(strict.ParentWitness.Status, strict.ParentWitness.Findings))
		})
	}
}

func TestLaterFormProducerSelectionKeepsItsOwnNote(t *testing.T) {
	opts := Options{CheckpointKeys: laterFormKeys(t, "log:strict-vectors")}
	bundle := laterFormBundle(t, "selected-ml-dsa-no-key", laterFormEdit{contentType: laterFormV2})
	want := claimShape("withheld", []string{"selection_not_checkable", "checkpoint_unverified", findingLaterForm})
	plain := VerifyBundleWithOptions(bundle, opts)
	assert.Equal(t, want, claimShape(plain.IntervalCoverage.Status, plain.IntervalCoverage.Findings))
	assert.Equal(t, laterFormWithheld, claimShape(plain.PerRecordMembership.Status, plain.PerRecordMembership.Findings))
	strict := VerifyStrict(bundle, StrictOptions{Options: opts})
	assert.Equal(t, want, strictClaim(t, strict, "interval_coverage"))
	assert.Equal(t, laterFormWithheld, strictClaim(t, strict, "per_record_membership"))
	page := VerifyBundleForPageWithOptions(bundle, opts)
	assert.False(t, Verified(page))
	assert.True(t, Drawable(page))
}

func TestLaterFormWhatDoesNotNeedItsContentsCanStillFail(t *testing.T) {
	opts := Options{CheckpointKeys: laterFormKeys(t, "log:strict-vectors")}
	later := laterFormEdit{contentType: laterFormV2}
	verify := func(bundle map[string]interface{}) StrictResult { //nolint:antislop // a test edits the decoded Bundle
		assert.False(t, Drawable(VerifyBundleForPageWithOptions(bundle, opts)))
		strict := VerifyStrict(bundle, StrictOptions{Options: opts})
		assert.Equal(t, VerdictInvalid, strict.Verdict)
		return strict
	}

	changed := laterFormBundle(t, "eddsa-covering-key", later)
	// SAFETY: the committed case states records as an array.
	object(t, changed["records"].([]interface{})[0])["action_type"] = "changed"
	assert.Equal(t, "fail", strictClaim(t, verify(changed), "records")["status"])

	proof := verify(laterFormBundle(t, "ml-dsa-no-key-bad-proof", later))
	assert.Contains(t, []string{proof.IntervalCoverage.Status, proof.PerRecordMembership.Status}, "fail")
	for _, claim := range []ClaimResult{proof.IntervalCoverage, proof.PerRecordMembership} {
		assert.False(t, claim.Status == "fail" && slices.Contains(claim.Findings, findingLaterForm))
	}

	missing := laterFormBundle(t, "eddsa-covering-key", later)
	delete(object(t, missing["checkpoint"]), "root")
	assert.Equal(t, claimShape("fail", []string{"checkpoint_field_missing:root"}), strictClaim(t, verify(missing), "checkpoint"))

	other := laterFormBundle(t, "eddsa-covering-key", later)
	object(t, other["checkpoint"])["log_id"] = "log:other"
	assert.Equal(t, claimShape("fail", []string{"checkpoint_field_mismatch:log_id"}), strictClaim(t, verify(other), "checkpoint"))
}

func TestLaterFormWithoutAKeyForTheLogIsOnlyUnverified(t *testing.T) {
	for name, keys := range map[string][]checkpoint.TrustedSigner{
		"no list": nil, "empty list": {}, "another log's key": laterFormKeys(t, "log:other"),
	} {
		t.Run(name, func(t *testing.T) {
			bundle := laterFormBundle(t, "eddsa-covering-key", laterFormEdit{contentType: laterFormV2})
			strict := VerifyStrict(bundle, StrictOptions{Options: Options{CheckpointKeys: keys}})
			assert.Equal(t, VerdictIncomplete, strict.Verdict)
			for _, claim := range []string{"checkpoint", "interval_coverage", "per_record_membership"} {
				assert.Equal(t, claimShape("withheld", []string{"checkpoint_unverified"}), strictClaim(t, strict, claim))
			}
		})
	}
}

// What is altered, or not marked as a later form, fails as it always has.
func TestLaterFormOnlyItsOwnMarkCounts(t *testing.T) {
	const current = "application/cll-checkpoint+cbor"
	commitment := func(value interface{}) func(*testing.T, []byte) []byte {
		return func(t *testing.T, payload []byte) []byte {
			t.Helper()
			var claims map[string]interface{}
			require.NoError(t, cbor.Unmarshal(payload, &claims))
			if claims["commitment"] = value; value == nil {
				delete(claims, "commitment")
			}
			canonical, err := cbor.CoreDetEncOptions().EncMode()
			require.NoError(t, err)
			out, err := canonical.Marshal(claims)
			require.NoError(t, err)
			return out
		}
	}
	for name, edit := range map[string]laterFormEdit{
		"altered":            {contentType: laterFormV2, alter: true},
		"another case":       {contentType: "application/cll-checkpoint-V2"},
		"a leading zero":     {contentType: "application/cll-checkpoint-v02"},
		"v1":                 {contentType: "application/cll-checkpoint-v1"},
		"something after it": {contentType: laterFormV2 + "+cbor"},
		"commitment text":    {contentType: current, payload: commitment("text")},
		"commitment short":   {contentType: current, payload: commitment(make([]byte, 31))},
		"commitment missing": {contentType: current, payload: commitment(nil)},
	} {
		t.Run(name, func(t *testing.T) {
			bundle := outcomeBundle(t, "eddsa-covering-key")
			edit.resign(t, object(t, bundle["checkpoint"]))
			opts := Options{CheckpointKeys: laterFormKeys(t, "log:strict-vectors")}
			strict := VerifyStrict(bundle, StrictOptions{Options: opts})
			assert.Equal(t, VerdictInvalid, strict.Verdict)
			assert.Equal(t, "fail", strictClaim(t, strict, "checkpoint")["status"])
			assert.Equal(t, "fail", strict.IntervalCoverage.Status)
			assert.NotContains(t, strict.PerRecordMembership.Findings, findingLaterForm)
		})
	}
}

// The control: signed again in today's form, the same Bundle verifies.
func TestLaterFormLeavesTodaysFormAsItWas(t *testing.T) {
	bundle := outcomeBundle(t, "eddsa-covering-key")
	laterFormEdit{contentType: "application/cll-checkpoint+cbor"}.resign(t, object(t, bundle["checkpoint"]))
	strict := VerifyStrict(bundle, StrictOptions{Options: Options{CheckpointKeys: laterFormKeys(t, "log:strict-vectors")}})
	assert.Equal(t, claimShape("pass", nil), strictClaim(t, strict, "checkpoint"))
	assert.Equal(t, claimShape("pass", nil), strictClaim(t, strict, "interval_coverage"))
}

func TestLaterFormEmptyHistoryIsLabelledOnItsCheckpointAlone(t *testing.T) {
	needsLaterForm(t)
	cases := earlierFormCases(t)
	i := slices.IndexFunc(cases, func(c earlierFormCase) bool { return c.Kind == "empty" })
	require.GreaterOrEqual(t, i, 0)
	bundle := cases[i].Bundle
	stated := object(t, bundle["checkpoint"])
	laterFormEdit{contentType: laterFormV2}.resign(t, stated)
	logID, ok := stated["log_id"].(string)
	require.True(t, ok)
	opts := Options{CheckpointKeys: laterFormKeys(t, logID)}
	strict := VerifyStrict(bundle, StrictOptions{Options: opts})
	assert.Equal(t, VerdictIncomplete, strict.Verdict)
	assert.Equal(t, claimShape("withheld", []string{findingLaterForm}), strictClaim(t, strict, "checkpoint"))
	assert.Equal(t, claimShape("withheld", []string{"no_records"}), strictClaim(t, strict, "interval_coverage"))
	assert.True(t, Drawable(VerifyBundleForPageWithOptions(bundle, opts)))
}

func TestLaterFormLabelsTheParentLogWitness(t *testing.T) {
	needsLaterForm(t)
	both := laterFormKeys(t, "log:strict-vectors", "log:parent")
	// The leaf commits to the octets of the Bundle's or the earlier checkpoint,
	// so a statement signed again is not the one the parent log holds: that
	// still fails. Without the parent log's key that entry is not checked.
	notHeld := claimShape("fail", []string{"parent_witness_entry_not_included"})
	for _, c := range []struct {
		part, id string
		keys     []checkpoint.TrustedSigner
		want     map[string]interface{}
	}{
		{"parent", "parent-witness-covered", both, laterFormWithheld},
		{"checkpoint", "parent-witness-covered", both, notHeld},
		{"checkpoint", "parent-witness-covered", both[:1], laterFormWithheld},
		{"earlier", "parent-witness-earlier-uncovered", both, notHeld},
		{"earlier", "parent-witness-earlier-uncovered", both[:1], laterFormWithheld},
	} {
		t.Run(c.part, func(t *testing.T) {
			bundle := outcomeBundle(t, c.id)
			// One key signs them all: another signer is a failure of its own.
			for name, stated := range witnessedParts(t, bundle) {
				edit := laterFormEdit{contentType: todaysForm}
				if name == c.part {
					edit.contentType = laterFormV2
				}
				edit.resign(t, stated)
			}
			strict := VerifyStrict(bundle, StrictOptions{Options: Options{CheckpointKeys: c.keys}})
			require.NotNil(t, strict.ParentWitness)
			assert.Equal(t, c.want, claimShape(strict.ParentWitness.Status, strict.ParentWitness.Findings))
			if strict.ParentWitness.Status == "withheld" {
				assert.Equal(t, VerdictIncomplete, strict.Verdict)
			}
		})
	}
}

// witnessedParts is each stated checkpoint of a Bundle with a parent-log
// witness, by the member that holds it.
func witnessedParts(t *testing.T, bundle map[string]interface{}) map[string]map[string]interface{} { //nolint:antislop // a test edits the decoded Bundle
	t.Helper()
	parts := map[string]map[string]interface{}{"checkpoint": object(t, bundle["checkpoint"])}
	for _, name := range []string{"parent", "earlier"} {
		if part, present := parentBlock(t, bundle)[name]; present {
			parts[name] = object(t, object(t, part)["checkpoint"])
		}
	}
	return parts
}

// The signed header of a later form names its log and key, so a stated copy
// that differs is wrong whatever the payload holds.
func TestLaterFormSignedLogAndKeyAreCompared(t *testing.T) {
	opts := Options{CheckpointKeys: laterFormKeys(t, "log:strict-vectors")}
	edit := laterFormEdit{contentType: laterFormV2}
	bundle := laterFormBundle(t, "eddsa-covering-key", edit)
	object(t, bundle["checkpoint"])["log_id"] = "log:other"
	object(t, bundle["completeness_certificate"])["log_id"] = "log:other"
	plain := VerifyBundleWithOptions(bundle, opts)
	assert.Equal(t, claimShape("fail", []string{"checkpoint_authentication_invalid"}), claimShape(plain.IntervalCoverage.Status, plain.IntervalCoverage.Findings))
	strict := VerifyStrict(bundle, StrictOptions{Options: opts})
	assert.Equal(t, VerdictInvalid, strict.Verdict)
	assert.Equal(t, claimShape("fail", []string{"checkpoint_field_mismatch:log_id"}), strictClaim(t, strict, "checkpoint"))

	bundle = laterFormBundle(t, "eddsa-covering-key", edit)
	object(t, bundle["checkpoint"])["key_id"] = strings.Repeat("00", 32)
	strict = VerifyStrict(bundle, StrictOptions{Options: opts})
	assert.Equal(t, VerdictInvalid, strict.Verdict)
	assert.Equal(t, claimShape("fail", []string{"checkpoint_field_mismatch:key_id"}), strictClaim(t, strict, "checkpoint"))
}

func TestLaterFormParentBlockComparesItsSignedLogAndKey(t *testing.T) {
	needsLaterForm(t)
	shared := loadOutcomeCases(t).options(t, outcomeCase{CheckpointKeys: &[]string{"eddsa", "eddsa-for-the-parent-log"}}).CheckpointKeys
	keys := slices.Concat(shared, laterFormKeys(t, "log:strict-vectors", "log:parent"))
	for _, c := range []struct{ id, part, logID, finding string }{
		{"parent-witness-covered", "parent", "", "parent_witness_parent_signer_differs"},
		{"parent-witness-covered", "checkpoint", "", "parent_witness_parent_signer_differs"},
		{"parent-witness-earlier-uncovered", "earlier", "", "parent_witness_earlier_checkpoint_not_this_log"},
		{"parent-witness-covered", "parent", "log:other", "parent_witness_parent_log_id_mismatch"},
		{"parent-witness-covered", "block", "log:other", "parent_witness_leaf_does_not_name_this_checkpoint"},
	} {
		t.Run(c.part+" "+c.finding, func(t *testing.T) {
			bundle := outcomeBundle(t, c.id)
			block := parentBlock(t, bundle)
			for name, stated := range witnessedParts(t, bundle) {
				// Without a log to change, the others keep the key the shared
				// case signed them with.
				if c.logID != "" || name == c.part {
					laterFormEdit{contentType: laterFormV2}.resign(t, stated)
				}
			}
			switch {
			case c.part == "block":
				block["log_id"] = c.logID
			case c.logID != "":
				object(t, block[c.part])["log_id"] = c.logID
			}
			strict := VerifyStrict(bundle, StrictOptions{Options: Options{CheckpointKeys: keys}})
			assert.Equal(t, VerdictInvalid, strict.Verdict)
			require.NotNil(t, strict.ParentWitness)
			assert.Equal(t, claimShape("fail", []string{c.finding}), claimShape(strict.ParentWitness.Status, strict.ParentWitness.Findings))
		})
	}
}

func TestLaterFormLabelsAJoinWhoseKeyWouldComeFromIt(t *testing.T) {
	needsLaterForm(t)
	cases := earlierFormCases(t)
	i := slices.IndexFunc(cases, func(c earlierFormCase) bool { return c.ID == "earlier-form-key-from-checkpoint" })
	require.GreaterOrEqual(t, i, 0)
	bundle := cases[i].Bundle
	block := object(t, object(t, bundle["extensions"])[ComposedKind])
	var logIDs []string
	// SAFETY: the committed block states members as an array.
	for _, raw := range block["members"].([]interface{}) {
		member := object(t, raw)
		body := object(t, member["bundle"])
		stated := object(t, body["checkpoint"])
		logID, ok := stated["log_id"].(string)
		require.True(t, ok)
		logIDs = append(logIDs, logID)
		// SAFETY: a member Bundle states records as an array.
		if _, signed := object(t, body["records"].([]interface{})[0])["signature"]; signed {
			continue
		}
		laterFormEdit{contentType: laterFormV2}.resign(t, stated)
		digest, err := BundleDigest(body)
		require.NoError(t, err)
		member["digest"] = digest
	}
	digest, err := ComposedDigest(block)
	require.NoError(t, err)
	block["composed_digest"] = digest
	result := VerifyBundleWithOptions(bundle, Options{CheckpointKeys: laterFormKeys(t, logIDs...)})
	i = slices.IndexFunc(result.Extensions, func(e ExtensionResult) bool { return e.Composed != nil })
	require.GreaterOrEqual(t, i, 0)
	composed := result.Extensions[i].Composed
	assert.Equal(t, "withheld", composed.Status, composed.Findings)
	require.Len(t, composed.Joins, 1)
	assert.Equal(t, "not_derivable", composed.Joins[0].Result)
	assert.Equal(t, []string{findingLaterForm}, composed.Joins[0].Findings)
}
