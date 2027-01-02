// SPDX-License-Identifier: BSD-3-Clause
package bundle

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strconv"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/witness"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
)

// ParentLogWitnessKind is the extension kind of a parent-log witness
// (Evidence Bundle -03, "The parent-log-witness/v1 Extension").
const ParentLogWitnessKind = "parent-log-witness/v1"

// ParentWitnessMaxPath is the most hashes a parent-log-witness path may hold.
const ParentWitnessMaxPath = 32

// ParentWitnessExtent is how much of the log a passed parent-log witness
// covers: the leaf counts of the covered checkpoint and of the Bundle's
// checkpoint. The extent is whole when Entries equals Of.
type ParentWitnessExtent struct {
	Entries uint64
	Of      uint64
}

// ParentWitnessResult is the result of a parent-log-witness/v1 block. Status
// is "pass", "withheld" or "fail". Extent is set only when Status is "pass";
// it is computed from the verified checkpoints, never read from the block.
// Receipts are the Receipts over the parent checkpoint, checked once every
// link of the chain held.
type ParentWitnessResult struct {
	Status   string
	Findings []string
	Extent   *ParentWitnessExtent
	Receipts []witness.ReceiptResult
}

func parentWitnessFail(finding string) ParentWitnessResult {
	return ParentWitnessResult{Status: witness.StatusFail, Findings: []string{finding}}
}

// uintValue is a JSON integer from 0 to 2^53-1: never a boolean, a string or
// a float such as 4.0.
func uintValue(value interface{}) (uint64, bool) {
	parsed, ok := integer(value)
	if !ok || parsed < 0 {
		return 0, false
	}
	return uint64(parsed), true
}

// signedCheckpointOf verifies stated["checkpoint"]["cose"] under the signers
// the caller trusts. Its outcome is malformed when the value is not unpadded
// canonical base64url or does not decode as a checkpoint, no-covering-key
// when no signer covers it, later-form when this version does not know its
// form, and signature-invalid when it otherwise does not
// verify; the signed fields and octets come only with verified. A statement
// whose signature holds but whose claims are out of key order is malformed
// here, as it was before CLL named that case.
func signedCheckpointOf(stated interface{}, trusted []checkpoint.TrustedSigner) (witness.SignedCheckpoint, []byte, checkpoint.Outcome) {
	none := witness.SignedCheckpoint{}
	object, _ := stated.(map[string]interface{})
	nested, _ := object["checkpoint"].(map[string]interface{})
	encoded, isString := nested["cose"].(string)
	if !isString || !b64url.MatchString(encoded) {
		return none, nil, checkpoint.OutcomeMalformed
	}
	cose, err := strictB64URL.DecodeString(encoded)
	if err != nil {
		return none, nil, checkpoint.OutcomeMalformed
	}
	signed, err := parseCheckpoint(cose, trusted)
	if err != nil {
		outcome := checkpoint.StatementOutcome(cose, trusted)
		if errors.Is(err, witness.ErrCheckpointUnprotectedHeader) {
			return none, nil, checkpoint.OutcomeMalformed
		}
		if outcome == checkpoint.OutcomeVerified {
			outcome = checkpoint.OutcomeSignatureInvalid
		}
		// Refused as malformed before CLL named this case, and still: a
		// witnessed checkpoint out of key order is not read as unchecked.
		if outcome == checkpoint.OutcomeClaimsNotDeterministic {
			outcome = checkpoint.OutcomeMalformed
		}
		if notRead(outcome) {
			// The octets are still what a leaf commits to.
			return none, cose, outcome
		}
		return none, nil, outcome
	}
	return signed, cose, checkpoint.OutcomeVerified
}

// parseConsistencyProof reads the block's consistency proof, or reports false
// when its shape is not the draft's: v 1, kind "consistency", old_size and
// new_size integers, old_peaks and new_peaks lists of lowercase 64-hex
// hashes, and witness a list of such lists.
func parseConsistencyProof(raw interface{}) (mmr.ConsistencyProof, bool) {
	m, isObject := raw.(map[string]interface{})
	if !isObject {
		return mmr.ConsistencyProof{}, false
	}
	v, vOK := uintValue(m["v"])
	oldSize, oldOK := uintValue(m["old_size"])
	newSize, newOK := uintValue(m["new_size"])
	oldPeaks, oldErr := hashes(m["old_peaks"])
	newPeaks, newErr := hashes(m["new_peaks"])
	paths, pathsOK := m["witness"].([]interface{})
	if m["kind"] != "consistency" || !vOK || v != 1 || !oldOK || !newOK || oldErr != nil || newErr != nil || !pathsOK {
		return mmr.ConsistencyProof{}, false
	}
	witnessPaths := make([][][]byte, len(paths))
	for i, path := range paths {
		decoded, err := hashes(path)
		if err != nil {
			return mmr.ConsistencyProof{}, false
		}
		witnessPaths[i] = decoded
	}
	return mmr.ConsistencyProof{
		V: 1, Kind: "consistency", OldSize: oldSize, NewSize: newSize,
		OldPeaks: oldPeaks, Witness: witnessPaths, NewPeaks: newPeaks,
	}, true
}

// parentWitnessLeaf is the tree leaf naming a checkpoint:
// SHA-256(0x00 || JCS({checkpoint_sha256, log_id, salt, size})).
func parentWitnessLeaf(logID string, size uint64, checkpointCOSE []byte, salt string) ([]byte, bool) {
	digest := sha256.Sum256(checkpointCOSE)
	body, err := canonical.JCS(map[string]interface{}{
		"checkpoint_sha256": hex.EncodeToString(digest[:]),
		"log_id":            logID,
		"salt":              salt,
		"size":              json.Number(strconv.FormatUint(size, 10)),
	})
	if err != nil {
		return nil, false
	}
	leaf := sha256.Sum256(append([]byte{0}, body...))
	return leaf[:], true
}

// parentWitnessRoot is the tree root from a leaf, its index and its path
// (leaf first); an interior node is SHA-256(0x01 || left || right).
func parentWitnessRoot(leaf []byte, index uint64, path [][]byte) []byte {
	h := leaf
	for level, sibling := range path {
		buffer := make([]byte, 0, 1+2*sha256.Size)
		buffer = append(buffer, 1)
		if (index>>uint(level))&1 == 0 {
			buffer = append(append(buffer, h...), sibling...)
		} else {
			buffer = append(append(buffer, sibling...), h...)
		}
		sum := sha256.Sum256(buffer)
		h = sum[:]
	}
	return h
}

// VerifyParentLogWitness checks a parent-log-witness/v1 block against the
// Bundle's signed checkpoint (signed and checkpointCOSE; nil when the
// checkpoint was not authenticated, signed alone nil when it is of a later
// form) and the Receipts over the parent
// checkpoint under directory. It applies the draft's checks in order and
// stops at the first that fails; it never panics on its input.
func VerifyParentLogWitness(block interface{}, signed *witness.SignedCheckpoint, checkpointCOSE []byte, directory witness.Directory) ParentWitnessResult {
	return VerifyParentLogWitnessWithKeys(block, signed, checkpointCOSE, directory, nil)
}

// VerifyParentLogWitnessWithKeys is VerifyParentLogWitness checking the
// block's earlier and parent checkpoints under the signers the caller trusts
// (see Options.CheckpointKeys).
func VerifyParentLogWitnessWithKeys(block interface{}, signed *witness.SignedCheckpoint, checkpointCOSE []byte, directory witness.Directory, trusted []checkpoint.TrustedSigner) ParentWitnessResult {
	result := verifyParentLogWitnessWithKeys(block, signed, checkpointCOSE, directory, trusted)
	labelParentWitness(&result, checkpointCOSE, block, trusted)
	ownLaterForm := signed == nil && checkpointCOSE != nil && isLaterForm(checkpointCOSE, trusted)
	if result.Status != witness.StatusFail && (ownLaterForm || blockStatesLaterForm(block, trusted)) {
		result.Findings = append(slices.Clone(result.Findings), findingLaterForm)
	}
	return result
}

// blockStatesLaterForm reports whether the block's parent or earlier
// checkpoint is of a later form.
func blockStatesLaterForm(block interface{}, trusted []checkpoint.TrustedSigner) bool {
	object, _ := block.(map[string]interface{})
	parent, _ := object["parent"].(map[string]interface{})
	earlier, _ := object["earlier"].(map[string]interface{})
	return statedLaterForm(parent["checkpoint"], trusted) || statedLaterForm(earlier["checkpoint"], trusted)
}

// verifyParentLogWitnessWithKeys is VerifyParentLogWitnessWithKeys before the
// draft -01 label.
func verifyParentLogWitnessWithKeys(block interface{}, signed *witness.SignedCheckpoint, checkpointCOSE []byte, directory witness.Directory, trusted []checkpoint.TrustedSigner) ParentWitnessResult {
	// Of a Bundle's checkpoint in a later form only the octets and the signed
	// header's log and key are known: the checks that need no other field of it
	// run, and none of them makes it pass.
	if checkpointCOSE == nil || signed == nil && !isLaterForm(checkpointCOSE, trusted) {
		return ParentWitnessResult{Status: witness.StatusWithheld, Findings: []string{"checkpoint_unverified"}}
	}
	object, isObject := block.(map[string]interface{})
	if !isObject {
		return parentWitnessFail("parent_witness_malformed")
	}

	// An earlier or parent checkpoint that no key covers, or of a later form,
	// leaves the block not shown, after every check that does not need its signed fields.
	unchecked := ParentWitnessResult{Status: witness.StatusWithheld, Findings: []string{"checkpoint_unverified"}}
	identityOf := func(signed *witness.SignedCheckpoint, octets []byte) *checkpointIdentity {
		if signed != nil {
			return &checkpointIdentity{logID: signed.LogID, keyID: signed.KeyID}
		}
		return laterFormIdentity(octets, trusted)
	}
	own := identityOf(signed, checkpointCOSE)
	coveredIdentity := own
	covered, coveredCOSE := witness.SignedCheckpoint{}, checkpointCOSE
	coveredChecked := signed != nil
	if coveredChecked {
		covered = *signed
	}
	if earlier, present := object["earlier"]; present {
		prior, priorCOSE, outcome := signedCheckpointOf(earlier, trusted)
		switch outcome {
		case checkpoint.OutcomeMalformed:
			return parentWitnessFail("parent_witness_earlier_checkpoint_malformed")
		case checkpoint.OutcomeSignatureInvalid:
			return parentWitnessFail("parent_witness_earlier_checkpoint_signature_invalid")
		}
		earlierObject, _ := earlier.(map[string]interface{})
		verifiedPrior := &prior
		if outcome != checkpoint.OutcomeVerified {
			verifiedPrior = nil
		}
		coveredIdentity = identityOf(verifiedPrior, priorCOSE)
		if coveredIdentity.differs(own) {
			return parentWitnessFail("parent_witness_earlier_checkpoint_not_this_log")
		}
		proof, proofOK := parseConsistencyProof(earlierObject["consistency_proof"])
		if notRead(outcome) {
			if !proofOK || signed != nil && proof.NewSize != signed.MMRSize {
				return parentWitnessFail("parent_witness_earlier_checkpoint_not_a_prefix")
			}
			coveredChecked = false
		} else if signed == nil {
			if !proofOK || proof.OldSize != prior.MMRSize {
				return parentWitnessFail("parent_witness_earlier_checkpoint_not_a_prefix")
			}
			covered, coveredChecked = prior, true
		} else {
			if prior.MMRSize >= signed.MMRSize {
				return parentWitnessFail("parent_witness_earlier_checkpoint_not_this_log")
			}
			oldRoot, oldErr := hex.DecodeString(prior.Root)
			newRoot, newErr := hex.DecodeString(signed.Root)
			if !proofOK || proof.OldSize != prior.MMRSize || proof.NewSize != signed.MMRSize ||
				oldErr != nil || newErr != nil || !mmr.VerifyConsistency(oldRoot, newRoot, proof) {
				return parentWitnessFail("parent_witness_earlier_checkpoint_not_a_prefix")
			}
			covered = prior
		}
		coveredCOSE = priorCOSE
	}

	logID, logOK := object["log_id"].(string)
	size, sizeOK := uintValue(object["size"])
	if !logOK || !sizeOK || coveredIdentity != nil && logID != coveredIdentity.logID || coveredChecked && size != covered.MMRSize {
		return parentWitnessFail("parent_witness_leaf_does_not_name_this_checkpoint")
	}
	rawPath, pathIsList := object["path"].([]interface{})
	var path [][]byte
	var pathErr error
	if pathIsList {
		path, pathErr = hashes(rawPath)
	}
	if !pathIsList || len(rawPath) > ParentWitnessMaxPath || pathErr != nil {
		return parentWitnessFail("parent_witness_path_malformed")
	}
	salt, saltOK := object["salt"].(string)
	index, indexOK := uintValue(object["index"])
	if !saltOK || salt == "" || !indexOK || index >= uint64(1)<<uint(len(path)) {
		return parentWitnessFail("parent_witness_leaf_malformed")
	}
	leaf, leafOK := parentWitnessLeaf(logID, size, coveredCOSE, salt)
	if !leafOK {
		return parentWitnessFail("parent_witness_leaf_malformed")
	}
	root := parentWitnessRoot(leaf, index, path)

	parentSigned, parentCOSE, outcome := signedCheckpointOf(object["parent"], trusted)
	switch outcome {
	case checkpoint.OutcomeMalformed:
		return parentWitnessFail("parent_witness_parent_checkpoint_malformed")
	case checkpoint.OutcomeSignatureInvalid:
		return parentWitnessFail("parent_witness_parent_checkpoint_signature_invalid")
	}
	parentChecked := outcome == checkpoint.OutcomeVerified
	verifiedParent := &parentSigned
	if !parentChecked {
		verifiedParent = nil
	}
	parentIdentity := identityOf(verifiedParent, parentCOSE)
	if parentIdentity != nil && own != nil && parentIdentity.keyID != own.keyID {
		return parentWitnessFail("parent_witness_parent_signer_differs")
	}
	parent, _ := object["parent"].(map[string]interface{})
	if parentLogID, isString := parent["log_id"].(string); !isString || parentIdentity != nil && parentLogID != parentIdentity.logID {
		return parentWitnessFail("parent_witness_parent_log_id_mismatch")
	}
	entryIndex, entryOK := uintValue(parent["entry_index"])
	inclusion, inclusionErr := parseInclusionProof(parent["inclusion_proof"])
	format, known := leafFormatOf(memberOf(parent, "leaf"))
	if !known || !entryOK || inclusionErr != nil || inclusion.LeafIndex != entryIndex {
		return parentWitnessFail("parent_witness_entry_not_included")
	}
	if parentChecked {
		parentRoot, rootErr := hex.DecodeString(parentSigned.Root)
		if inclusion.Size != parentSigned.MMRSize || rootErr != nil ||
			!mmr.VerifyInclusionWithLeafFormat(format, parentRoot, parentSigned.MMRSize, entryIndex, root, inclusion) {
			return parentWitnessFail("parent_witness_entry_not_included")
		}
	}
	if !parentChecked {
		if malformed := malformedReceipts(parent["witnesses"]); outcome == outcomeLaterForm && len(malformed) != 0 {
			return ParentWitnessResult{Status: witness.StatusFail, Findings: malformed}
		}
		return unchecked
	}

	// The receipts are over the parent checkpoint, so a bad one fails even
	// when the checkpoint the leaf names was not checked.
	status, findings, receipts := witness.VerifyReceipts(parent["witnesses"], &parentSigned, parentCOSE, directory)
	if (signed == nil || !coveredChecked) && status != witness.StatusFail {
		return unchecked
	}
	result := ParentWitnessResult{Status: status, Findings: findings, Receipts: receipts}
	if status == witness.StatusPass {
		entries, entriesOK := mmr.LeafCount(covered.MMRSize)
		of, ofOK := mmr.LeafCount(signed.MMRSize)
		if entriesOK && ofOK {
			result.Extent = &ParentWitnessExtent{Entries: entries, Of: of}
		}
	}
	return result
}
