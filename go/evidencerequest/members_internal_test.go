// SPDX-License-Identifier: Apache-2.0

package evidencerequest

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Members are read by their exact names, and a value that is no map, a
// requirement the verifier does not hold among them, has none.
func TestMembersAreReadByExactName(t *testing.T) {
	reply, ok := readReplyMembers(map[string]any{"REASON": "r", "Artifact_digest": "d", "Sig": "s"})
	assert.True(t, ok)
	assert.False(t, reply.reason.present || reply.artifactDigest.present || reply.sig.present)
	request, ok := readRequestMembers(map[string]any{"Subject": map[string]any{}, "profile": nil})
	assert.True(t, ok)
	assert.Equal(t, requestMembers{profile: member{present: true}}, request)
	_, ok = readRequestMembers([]any{})
	assert.False(t, ok)
	_, ok = readReplyMembers("x")
	assert.False(t, ok)
	for _, v := range []any{nil, "x", map[string]any(nil)} {
		assert.Equal(t, requirementFacts{}, readRequirement(v))
	}
	assert.False(t, readRequirement(map[string]any{"profile": "quality", "out_of_scope_allowed": true}).outOfScopeAllowed())
}
