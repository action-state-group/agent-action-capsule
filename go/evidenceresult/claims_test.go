// SPDX-License-Identifier: BSD-3-Clause

package evidenceresult

import (
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func refusal(t *testing.T, err error) *Error {
	t.Helper()
	var refused *Error
	require.True(t, errors.As(err, &refused), "want a refusal, got %v", err)
	require.Len(t, refused.Claims, len(refused.Findings))
	return refused
}

// Every finding of every negative vector has its claim entry, and one whose
// text starts at claims[N] or /claims/N has that N.
func TestErrorClaimsOfTheVectors(t *testing.T) {
	located := regexp.MustCompile(`^(?:claims\[(\d+)\]|at /claims/(\d+)[/:])`)
	for _, name := range vectorCases(t) {
		if name[:4] != "neg-" {
			continue
		}
		t.Run(name, func(t *testing.T) {
			doc, records := load(t, name)
			_, err := Check(doc, records)
			refused := refusal(t, err)
			for i, text := range refused.Findings {
				if m := located.FindStringSubmatch(text); m != nil {
					want, err := strconv.Atoi(m[1] + m[2])
					require.NoError(t, err)
					assert.Equal(t, want, refused.Claims[i], text)
				} else {
					// SAFETY: the loaded vector Result has a claims array.
					assert.Less(t, refused.Claims[i], len(doc["claims"].([]interface{})), text)
				}
			}
		})
	}
}

// The findings whose text does not carry an index: about a claim the text
// names by id, or about no single claim.
func TestErrorClaimsByRule(t *testing.T) {
	for name, want := range map[string]int{
		"neg-out-of-scope-listed-in-met":          1, // bucket placement
		"neg-later-claim-in-bucket":               1,
		"neg-applies-from-not-a-date":             1,
		"neg-coverage-summary-does-not-recompute": noClaim, // the coverage_report
		"neg-coverage-correlated-counted-as-met":  noClaim,
		"neg-switch-disagrees-in-row":             noClaim, // several claims
		"neg-later-claim-in-population":           noClaim, // the counts
		"neg-later-unknown-counted":               noClaim,
		"neg-not-yet-in-force-wrong":              noClaim,
		"neg-not-yet-in-force-without-later":      noClaim,
		"neg-generated-at-impossible":             noClaim, // the dates
		"neg-as-of-not-a-date":                    noClaim,
		"neg-as-of-after-generated-at":            noClaim,
		"neg-requirements-covered-omits-claimed":  noClaim,
		"neg-requirements-covered-unaccounted":    noClaim,
	} {
		t.Run(name, func(t *testing.T) {
			doc, records := load(t, name)
			_, err := Check(doc, records)
			refused := refusal(t, err)
			found := false
			for i, text := range refused.Findings {
				if assert.NotEmpty(t, crossElementNegatives[name]) && regexp.MustCompile(regexp.QuoteMeta(crossElementNegatives[name])).MatchString(text) {
					found = true
					assert.Equal(t, want, refused.Claims[i], text)
				}
			}
			assert.True(t, found, "%v", refused.Findings)
		})
	}
}

// Findings no vector makes: a repeated id, a bucket naming no claim, a
// schema finding outside the claims, and the records supplied.
func TestErrorClaimsElsewhere(t *testing.T) {
	only := func(doc map[string]interface{}, records []Record, text string) int {
		t.Helper()
		_, err := CheckRecords(doc, records)
		refused := refusal(t, err)
		for i, finding := range refused.Findings {
			if regexp.MustCompile(text).MatchString(finding) {
				return refused.Claims[i]
			}
		}
		require.Fail(t, "no such finding", "%s in %v", text, refused.Findings)
		return 0
	}
	const name = "pos-example-org-calibration-result"

	doc, _ := load(t, name)
	// SAFETY: the loaded vector Result has a claims array.
	claims := doc["claims"].([]interface{})
	// SAFETY: the vector's first two claims are objects.
	claims[1].(map[string]interface{})["id"] = claims[0].(map[string]interface{})["id"]
	assert.Equal(t, 1, only(doc, nil, "duplicates claims"))

	doc, _ = load(t, name)
	// SAFETY: the calibration vector has an aggregate object with a buckets object.
	buckets := doc["aggregate"].(map[string]interface{})["buckets"].(map[string]interface{})
	// SAFETY: the calibration vector's met bucket is an array.
	buckets["met"] = append(buckets["met"].([]interface{}), "claim-99")
	assert.Equal(t, noClaim, only(doc, nil, "which has no claim"))

	doc, _ = load(t, name)
	delete(doc, "generated_at")
	assert.Equal(t, noClaim, only(doc, nil, "^at /: "))

	doc, _ = load(t, name)
	assert.Equal(t, noClaim, only(doc, []Record{{Digest: "aa", Withheld: true, Payload: map[string]interface{}{}}}, "marked withheld"))
}

func TestClaimAt(t *testing.T) {
	for location, want := range map[string]int{
		"/claims/0": 0, "/claims/12/close/peer": 12,
		"": noClaim, "/claims": noClaim, "/claims/": noClaim, "/claims/x": noClaim, "/aggregate/claims/1": noClaim,
	} {
		assert.Equal(t, want, claimAt(location), location)
	}
}

// The sufficiency rule alone refuses each of its vectors, and names the claim.
func TestReconcileSufficiencyVectors(t *testing.T) {
	seen := 0
	for _, name := range vectorCases(t) {
		if !strings.HasPrefix(name, "neg-reconcile-sufficiency-") {
			continue
		}
		seen++
		doc, records := load(t, name)
		_, err := Check(doc, records)
		refused := refusal(t, err)
		assert.Equal(t, []string{crossElementNegatives[name]}, refused.Findings, name)
		assert.Equal(t, []int{1}, refused.Claims, name)
	}
	assert.Equal(t, 9, seen)
}

// The sufficiency rule reads a tally exactly, whatever integer form the
// schema admits, and holds a later claim to its tallies (section 4.1).
func TestReconcileSufficiency(t *testing.T) {
	for _, tc := range []struct {
		name, tally, value, derived string
	}{
		{"pos-example-org-reconcile-result", "insufficient", "1e100", "GAP"},
		{"pos-example-org-reconcile-result", "unresolved", "7.0", "UNKNOWN"},
		{"pos-example-org-reconcile-result", "unresolved", "0.0", ""},
		{"pos-example-org-reconcile-later-result", "insufficient", "1", "GAP"},
	} {
		t.Run(tc.name+" "+tc.tally+" "+tc.value, func(t *testing.T) {
			doc, records := load(t, tc.name)
			// SAFETY: each reconcile vector listed above has an object as its second claim.
			claim := doc["claims"].([]interface{})[1].(map[string]interface{})
			// SAFETY: each reconcile vector listed above has a reconcile.tallies object in that claim.
			claim["reconcile"].(map[string]interface{})["tallies"].(map[string]interface{})[tc.tally] = json.Number(tc.value)
			_, err := Check(doc, records)
			if tc.derived == "" {
				require.NoError(t, err)
				return
			}
			refused := refusal(t, err)
			assert.Equal(t, []string{"claims[1].sufficiency is asserted SATISFIED but the claim's tallies give " + tc.derived}, refused.Findings)
			assert.Equal(t, []int{1}, refused.Claims)
		})
	}
}
