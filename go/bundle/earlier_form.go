// SPDX-License-Identifier: BSD-3-Clause
package bundle

import (
	"errors"
	"fmt"
	"slices"

	"github.com/action-state-group/agent-action-capsule/go/witness"
	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"
)

// A checkpoint in the draft -01 claims form is read by CLL's named read, so
// what rests on it keeps its result, and the claims that do carry
// findingEarlierForm. It is never reported as independently verified without
// that label.
const findingEarlierForm = "checkpoint_earlier_form"

// isEarlierForm reports CLL's outcome earlier-form: the statement checks out
// but is in the draft -01 form.
func isEarlierForm(statement []byte, trusted []checkpoint.TrustedSigner) bool {
	return checkpoint.StatementOutcome(statement, trusted) == checkpoint.OutcomeEarlierForm
}

// verifyRecord is witness.VerifyCheckpointRecord, and for a record in the
// draft -01 form CLL's named read of that form.
func verifyRecord(record checkpoint.Record, trusted []checkpoint.TrustedSigner) error {
	err := witness.VerifyCheckpointRecord(record, trusted)
	if err == nil || !record.EarlierForm() {
		return err
	}
	if trusted == nil {
		return record.VerifyEarlierFormSignature()
	}
	for _, signer := range trusted {
		if signer.LogID() == record.LogID && record.VerifyEarlierFormSignatureWith(signer) == nil {
			return nil
		}
	}
	return err
}

// exactNames reads a claim by its exact name only, as witness does.
var exactNames, _ = cbor.DecOptions{FieldNameMatching: cbor.FieldNameMatchingCaseSensitive}.DecMode()

// parseCheckpoint is witness.ParseSignedCheckpointWithKeys, reading the draft
// -01 form by the named read too.
func parseCheckpoint(statement []byte, trusted []checkpoint.TrustedSigner) (witness.SignedCheckpoint, error) {
	signed, err := witness.ParseSignedCheckpointWithKeys(statement, trusted)
	if err == nil || errors.Is(err, witness.ErrCheckpointUnprotectedHeader) || !isEarlierForm(statement, trusted) {
		return signed, err
	}
	record, err := checkpoint.ParseRecord(statement)
	if err != nil {
		return witness.SignedCheckpoint{}, err
	}
	if err := verifyRecord(record, trusted); err != nil {
		return witness.SignedCheckpoint{}, err
	}
	var message cose.Sign1Message
	if err := message.UnmarshalCBOR(statement); err != nil {
		return witness.SignedCheckpoint{}, fmt.Errorf("decode checkpoint statement: %w", err)
	}
	var claims struct {
		IssuedAt string `cbor:"issued_at"`
	}
	if err := exactNames.Unmarshal(message.Payload, &claims); err != nil || claims.IssuedAt == "" {
		return witness.SignedCheckpoint{}, fmt.Errorf("checkpoint issued_at is unreadable")
	}
	return witness.SignedCheckpoint{
		LogID: record.LogID, MMRSize: record.MMRSize, Root: record.Root, KeyID: record.KeyID,
		Timestamp: claims.IssuedAt, PrevSize: record.PrevSize, PrevRoot: record.PrevRoot,
	}, nil
}

// statedEarlierForm reports whether a stated checkpoint object's cose is in
// the draft -01 form.
func statedEarlierForm(stated interface{}, trusted []checkpoint.TrustedSigner) bool {
	object, _ := stated.(map[string]interface{})
	encoded, ok := object["cose"].(string)
	if !ok || !b64url.MatchString(encoded) {
		return false
	}
	statement, err := strictB64URL.DecodeString(encoded)
	return err == nil && isEarlierForm(statement, trusted)
}

// labelEarlierForm adds findingEarlierForm to a claim that rests on a draft -01
// checkpoint. Its status is unchanged: the signature was verified. A failed
// claim claims nothing and is left as it is.
func labelEarlierForm(claim *ClaimResult) {
	if claim.Status != "fail" && !slices.Equal(claim.Findings, []string{"no_records"}) &&
		!slices.Contains(claim.Findings, findingEarlierForm) {
		claim.Findings = append(slices.Clone(claim.Findings), findingEarlierForm)
	}
}

// labelParentWitness labels the parent log witness when the Bundle's
// checkpoint, the parent log's or the earlier one is in the draft -01 form.
func labelParentWitness(result *ParentWitnessResult, checkpointCOSE []byte, block interface{}, trusted []checkpoint.TrustedSigner) {
	if result.Status == witness.StatusFail {
		return
	}
	object, _ := block.(map[string]interface{})
	parent, _ := object["parent"].(map[string]interface{})
	earlier, _ := object["earlier"].(map[string]interface{})
	if (len(checkpointCOSE) != 0 && isEarlierForm(checkpointCOSE, trusted)) ||
		statedEarlierForm(parent["checkpoint"], trusted) || statedEarlierForm(earlier["checkpoint"], trusted) {
		result.Findings = append(slices.Clone(result.Findings), findingEarlierForm)
	}
}
