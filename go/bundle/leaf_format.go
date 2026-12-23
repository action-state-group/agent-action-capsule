// SPDX-License-Identifier: BSD-3-Clause

package bundle

import (
	"context"

	"github.com/action-state-group/checkpointed-local-log/go/mmr"
)

// leafFormatInvalid is the finding for a leaf member with any value but the
// two leaf formats.
const leafFormatInvalid = "leaf_format_invalid"

// LeafFormatSource is an optional ProofSource capability: the MMR leaf format
// the log is written in. BuildEvidenceBundle names it in the certificate. A
// source without it is taken to be a log in mmr.LeafFormatCLL02.
type LeafFormatSource interface {
	LeafFormat(ctx context.Context) (mmr.LeafFormat, error)
}

// leafFormatOf is the MMR leaf format owner (a certificate, or the parent
// block of parent-log-witness/v1) names in leaf: the older leaf when the
// member is absent, and false for any other value, null included (Bundle -05
// "The leaf of an entry"). A verifier computes this one format and never tries
// the other.
func leafFormatOf(owner map[string]interface{}) (mmr.LeafFormat, bool) {
	raw, stated := owner["leaf"]
	if !stated {
		return mmr.LeafFormatCLL02, true
	}
	text, _ := raw.(string)
	format := mmr.LeafFormat(text)
	return format, format == mmr.LeafFormatMMR01 || format == mmr.LeafFormatCLL02
}
