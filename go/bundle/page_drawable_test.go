// SPDX-License-Identifier: BSD-3-Clause

package bundle

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// A page shows a Bundle whose only shortfall is a checkpoint nobody checked,
// signed or not, and accepts only the signed one it could not check as
// nothing: the unsigned one still reads as Verified until
// agent-action-capsule#910.
func TestDrawableShowsAnUncheckedCheckpoint(t *testing.T) {
	cases := loadOutcomeCases(t)
	byID := map[string]outcomeCase{}
	for _, c := range cases.Cases {
		byID[c.ID] = c
	}
	unsigned := func(id string) map[string]interface{} {
		value := roundTrip(t, byID[id].Bundle)
		delete(value["checkpoint"].(map[string]interface{}), "cose")
		return value
	}
	for _, c := range []struct {
		name     string
		bundle   interface{}
		verified bool
	}{
		{"uncovered range", byID["ml-dsa-no-key-list"].Bundle, false},
		{"uncovered producer selection", byID["selected-ml-dsa-no-key"].Bundle, false},
		{"unsigned range", unsigned("eddsa-no-key-list"), true},
		{"unsigned producer selection", unsigned("selected-ml-dsa-no-key"), false},
	} {
		page := VerifyBundleForPage(c.bundle)
		assert.True(t, Drawable(page), c.name)
		assert.Equal(t, c.verified, Verified(page), c.name)
	}

	// Something else failing shows nothing.
	forged := roundTrip(t, byID["ml-dsa-no-key-list"].Bundle)
	record := forged["records"].([]interface{})[0].(map[string]interface{})
	signature := record["signature"].(string)
	record["signature"] = signature[:len(signature)-8] + strings.Repeat("0", 8)
	assert.Equal(t, VerdictInvalid, VerifyStrict(forged, StrictOptions{}).Verdict)
	assert.False(t, Drawable(VerifyBundleForPage(forged)))
	assert.False(t, Drawable(VerifyBundleForPage(byID["ml-dsa-no-key-bad-proof"].Bundle)))
	assert.False(t, Drawable(VerifyBundleForPage(byID["selected-ml-dsa-no-key-bad-proof"].Bundle)))
}
