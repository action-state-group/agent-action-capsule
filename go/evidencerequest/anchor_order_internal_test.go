// SPDX-License-Identifier: BSD-3-Clause

package evidencerequest

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Two unknown anchor members are refused with one text, naming the first in
// sort order, however the map is walked.
func TestUnknownAnchorMembersAreRefusedWithOneText(t *testing.T) {
	digest := strings.Repeat("0", 64)
	fields, ok := readReplyMembers(map[string]any{ //nolint:antislop // a reply as decoded
		"profile": "p", "request_digest": digest, "artifact_digest": digest, "responder": "r",
		"issued_at": "2026-12-28T00:00:00Z", "sig": "s", "subject": map[string]any{"record": digest},
		"anchor": map[string]any{"digest": digest, "x-b": "2", "x-a": "1"},
	})
	require.True(t, ok)
	for range 64 {
		_, err := readEnvelope(fields, "application/json")
		require.ErrorContains(t, err, `anchor member "x-a" is not digest or freshness`)
	}
}
