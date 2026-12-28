// SPDX-License-Identifier: BSD-3-Clause

package witness

import (
	"crypto/sha256"

	"github.com/fxamacker/cbor/v2"
)

// labelContinuity is cll-continuity's protected header label: a private-use
// stand-in for the draft's TBD1.
const labelContinuity = -65538

// Continuity is what a verified Receipt says about the witness's continuity
// check of a checkpoint (draft-mih-scitt-checkpointed-local-log, "Receipt
// Requirements"), as a fact for the caller. It is not a verdict: a Receipt
// with no assertion still verifies. The assertion means this only from a
// Transparency Service the caller knows to apply a Consistency Registration
// Policy; from any other service the draft defines no meaning.
type Continuity int

const (
	// ContinuityNotAsserted: no usable cll-continuity. It is absent or
	// malformed, names another checkpoint, has a status that does not apply,
	// or the receipt's binding has none. Nothing says the checkpoint
	// continues the earlier log.
	ContinuityNotAsserted Continuity = iota
	// ContinuityFirstCheckpoint: status 0, the first checkpoint the service
	// holds for the log.
	ContinuityFirstCheckpoint
	// ContinuityChecked: status 1, the service checked that the checkpoint
	// continues the state it held.
	ContinuityChecked
)

func continuityClaim(protected map[interface{}]interface{}) *ContinuityClaim { //nolint:antislop // COSE header map, keyed by integer or text labels
	value, isArray := protected[int64(labelContinuity)].([]interface{})
	if !isArray || len(value) != 2 {
		return nil
	}
	status, statusOK := value[0].(uint64)
	named, namedOK := value[1].([]byte)
	if !statusOK || status > 1 || !namedOK || len(named) != sha256.Size {
		return nil
	}
	return &ContinuityClaim{Status: status, Checkpoint: [sha256.Size]byte(named)}
}

// continuityOf is what claim says about the checkpoint statement
// checkpointCOSE, whose signature the caller verified.
func continuityOf(claim *ContinuityClaim, checkpointCOSE []byte, prevSize uint64) Continuity {
	if claim == nil {
		return ContinuityNotAsserted
	}
	var tag cbor.RawTag
	var parts []cbor.RawMessage
	var protected, payload []byte
	if cbor.Unmarshal(checkpointCOSE, &tag) != nil || cbor.Unmarshal(tag.Content, &parts) != nil || len(parts) != 4 ||
		cbor.Unmarshal(parts[0], &protected) != nil || cbor.Unmarshal(parts[2], &payload) != nil ||
		claim.Checkpoint != sha256.Sum256(sigStructure(protected, payload)) {
		return ContinuityNotAsserted
	}
	switch {
	case claim.Status == 1:
		return ContinuityChecked
	case claim.Status == 0 && prevSize == 0:
		return ContinuityFirstCheckpoint
	}
	return ContinuityNotAsserted
}
