// SPDX-License-Identifier: BSD-3-Clause

package evidenceresult

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/disclosure"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests here check a Result whose claims cite records by another digest
// than their JSON digest (section 4.1): a Capsule cited by its Capsule ID,
// whose judge record or header is its disclosed agent_input, and an
// evidence-book record of a published Capsule, cited by the carried
// Capsule's ID with the carried Capsule's disclosed agent_input. The cases
// start from the vectors and re-cite each record by a Capsule ID.

// standInCapsule is a format-4 Capsule committing to payload as its
// agent_input at the registered commitment path, standing in for one a log
// holds; only its Capsule ID is used. seq keeps two stand-ins with equal
// payloads apart. disclosure.Build confirms payload is a disclosure that
// verifies against the Capsule, the precondition CheckRecords states.
func standInCapsule(t *testing.T, seq int, payload interface{}) (map[string]interface{}, string) {
	t.Helper()
	committed, err := canonical.JSONDigest(payload)
	require.NoError(t, err)
	capsule := map[string]interface{}{
		"format_version":      "4",
		"canonicalization_id": canonical.CanonicalizationJCS,
		"action_id":           fmt.Sprintf("act-%d", seq),
		"model_attestation": map[string]interface{}{
			"compute_attestation": map[string]interface{}{"agent_input_digest": committed},
		},
	}
	_, err = disclosure.Build(capsule, map[string]interface{}{"agent_input": payload})
	require.NoError(t, err)
	id, err := canonical.ComputeCapsuleID(capsule)
	require.NoError(t, err)
	return capsule, id
}

// mentions reports whether value holds a string naming one of digests other
// than self that has no Capsule ID yet.
func mentions(value interface{}, self string, digests map[string]bool, ids map[string]string) bool {
	switch v := value.(type) {
	case map[string]interface{}:
		for _, item := range v {
			if mentions(item, self, digests, ids) {
				return true
			}
		}
	case []interface{}:
		for _, item := range v {
			if mentions(item, self, digests, ids) {
				return true
			}
		}
	case string:
		_, known := ids[v]
		return v != self && digests[v] && !known
	}
	return false
}

// recite returns a copy of value with every string equal to a key of ids
// replaced by its value: the Result's digest-refs and the records' link
// targets, moved from JSON digests to Capsule IDs.
func recite(t *testing.T, value interface{}, ids map[string]string) interface{} {
	t.Helper()
	switch v := value.(type) {
	case map[string]interface{}:
		out := make(map[string]interface{}, len(v))
		for key, item := range v {
			out[key] = recite(t, item, ids)
		}
		return out
	case []interface{}:
		out := make([]interface{}, len(v))
		for i, item := range v {
			out[i] = recite(t, item, ids)
		}
		return out
	case string:
		if id, ok := ids[v]; ok {
			return id
		}
	}
	return value
}

// citedByCapsuleID loads a vector and re-cites each of its records by the
// Capsule ID of a stand-in Capsule disclosing it as agent_input. It returns
// the re-cited document, the Records a caller resolves (digest = Capsule
// ID, payload = the disclosed agent_input, its link targets re-cited too),
// and each record's original JSON digest by position.
func citedByCapsuleID(t *testing.T, name string) (map[string]interface{}, []Record, []string) {
	t.Helper()
	doc, records := load(t, name)
	digests := make([]string, len(records))
	supplied := map[string]bool{}
	for i, record := range records {
		digest, err := canonical.JSONDigest(record)
		require.NoError(t, err)
		digests[i] = digest
		supplied[digest] = true
	}
	// A record's Capsule ID commits to its payload, link targets included,
	// so a record is re-cited only after every supplied record it links to.
	ids := map[string]string{}
	resolved := make([]Record, len(records))
	for len(ids) < len(records) {
		progressed := false
		for i, record := range records {
			if _, done := ids[digests[i]]; done || mentions(record, digests[i], supplied, ids) {
				continue
			}
			payload := recite(t, record, ids)
			_, id := standInCapsule(t, i, payload)
			require.NotEqual(t, digests[i], id)
			ids[digests[i]] = id
			resolved[i] = Record{Digest: id, Payload: payload}
			progressed = true
		}
		require.True(t, progressed, "%s: the records link to each other in a cycle", name)
	}
	// SAFETY: recite returns a map for a map, and doc is one.
	return recite(t, doc, ids).(map[string]interface{}), resolved, digests
}

func findings(t *testing.T, err error) []string {
	t.Helper()
	var refused *Error
	require.True(t, errors.As(err, &refused), "want a refusal, got %v", err)
	assert.False(t, refused.Schema)
	return refused.Findings
}

func TestCheckRecordsDirectEqualsCheck(t *testing.T) {
	for _, name := range []string{
		"pos-example-org-calibration-result",
		"pos-example-org-close-agreed-result",
		"pos-example-org-close-contested-result",
		"pos-example-org-close-unilateral-result",
		"neg-calibration-two-summaries",
		"neg-close-agreed-relabelled-contested",
	} {
		t.Run(name, func(t *testing.T) {
			doc, records := load(t, name)
			direct, digestFindings := directRecords(records)
			require.Empty(t, digestFindings)
			want, wantErr := Check(doc, records)
			got, gotErr := CheckRecords(doc, direct)
			assert.Equal(t, want, got)
			assert.Equal(t, wantErr, gotErr)
		})
	}
}

func TestCheckRecordsCalibrationCitedByCapsuleID(t *testing.T) {
	doc, records, _ := citedByCapsuleID(t, "pos-example-org-calibration-result")

	claims, err := CheckRecords(doc, records)
	require.NoError(t, err)
	assert.Equal(t, TypeCalibration, claims[2].Type)

	// The same Result through Check, which keys the judge records by their
	// JSON digest, names none of the Capsule IDs it cites: the refusal
	// #742 reported, kept for a caller that passes the wrong keys.
	judgeRecords := make([]map[string]interface{}, len(records))
	for i, record := range records {
		// SAFETY: citedByCapsuleID sets each Payload to recite of a record map, which is a map.
		judgeRecords[i] = record.Payload.(map[string]interface{})
	}
	_, err = Check(doc, judgeRecords)
	assert.Contains(t, findings(t, err)[0], "which names no record among the records supplied; its kind cannot be read")
}

// An evidence-book record of a published Capsule is cited by the carried
// Capsule's ID; what it discloses is the carried Capsule's agent_input,
// never the book record's own header.
func TestCheckRecordsEvidenceBookCarriedCapsule(t *testing.T) {
	doc, records, _ := citedByCapsuleID(t, "pos-example-org-calibration-result")
	carriers := make([]Record, len(records))
	for i, record := range records {
		// The carried Capsule is the stand-in citedByCapsuleID built; the
		// book record that carries it has its own Capsule ID, which the
		// Result does not cite.
		_, carriedID := standInCapsule(t, i, record.Payload)
		require.Equal(t, record.Digest, carriedID)
		bookHeader := map[string]interface{}{"record_type": "published_capsule", "book_id": "example-org", "subject_ref": carriedID}
		_, bookID := standInCapsule(t, 100+i, bookHeader)
		require.NotEqual(t, carriedID, bookID)
		carriers[i] = Record{Digest: carriedID, Payload: record.Payload}
	}
	_, err := CheckRecords(doc, carriers)
	require.NoError(t, err)

	// Keyed by the book record's own header instead, the summary reads as
	// a record of another kind and the claim is refused.
	header := carriers[0]
	header.Payload = map[string]interface{}{"record_type": "published_capsule", "subject_ref": header.Digest}
	_, err = CheckRecords(doc, append([]Record{header}, carriers[1:]...))
	got := findings(t, err)
	assert.Contains(t, got[0], "a record of kind <nil>; a calibration claim cites only")
	assert.Contains(t, got[1], "cites 0 calibration-summary/v1 record(s)")
}

func TestCheckRecordsCalibrationWithheld(t *testing.T) {
	doc, records, _ := citedByCapsuleID(t, "pos-example-org-calibration-result")
	// SAFETY: citedByCapsuleID sets each Payload to recite of a record map, which is a map.
	require.Equal(t, calibrationSummary, records[0].Payload.(map[string]interface{})["record_version"])

	t.Run("a withheld rating leaves the claim valid", func(t *testing.T) {
		withheld := append([]Record(nil), records...)
		withheld[1] = Record{Digest: records[1].Digest, Withheld: true}
		withheld[2] = Record{Digest: records[2].Digest, Withheld: true}
		_, err := CheckRecords(doc, withheld)
		require.NoError(t, err)
	})
	t.Run("the one summary must be disclosed", func(t *testing.T) {
		withheld := append([]Record(nil), records...)
		withheld[0] = Record{Digest: records[0].Digest, Withheld: true}
		_, err := CheckRecords(doc, withheld)
		assert.Equal(t, []string{"claims[2] cites 0 calibration-summary/v1 record(s); a calibration claim cites exactly one"}, findings(t, err))
	})
	t.Run("a withheld record is still a record that must be supplied", func(t *testing.T) {
		_, err := CheckRecords(doc, append([]Record(nil), records[0], records[1]))
		assert.Contains(t, findings(t, err)[0], fmt.Sprintf("cites %s..., which names no record among the records supplied", records[2].Digest[:12]))
	})
	t.Run("a disclosed value that is not an object is a record of no kind", func(t *testing.T) {
		for _, payload := range []interface{}{nil, json.Number("1"), "human-rating/v1", []interface{}{}} {
			disclosed := append([]Record(nil), records...)
			disclosed[1] = Record{Digest: records[1].Digest, Payload: payload}
			_, err := CheckRecords(doc, disclosed)
			assert.Contains(t, findings(t, err)[0], "a record of kind <nil>; a calibration claim cites only", "payload %#v", payload)
		}
	})
	t.Run("the Capsule passed instead of its agent_input is a record of no kind", func(t *testing.T) {
		capsule, id := standInCapsule(t, 1, records[1].Payload)
		wrapped := append([]Record(nil), records...)
		wrapped[1] = Record{Digest: id, Payload: capsule}
		_, err := CheckRecords(doc, wrapped)
		assert.Contains(t, findings(t, err)[0], "a record of kind <nil>; a calibration claim cites only")
	})
	t.Run("withheld with a payload is refused", func(t *testing.T) {
		marked := append([]Record(nil), records...)
		marked[1].Withheld = true
		_, err := CheckRecords(doc, marked)
		assert.Contains(t, findings(t, err)[0], "is marked withheld but carries a payload")
	})
}

func TestCheckRecordsCloseCitedByCapsuleID(t *testing.T) {
	for name, state := range map[string]string{
		"pos-example-org-close-agreed-result":     "AGREED",
		"pos-example-org-close-contested-result":  "CONTESTED",
		"pos-example-org-close-unilateral-result": "UNILATERAL",
	} {
		t.Run(name, func(t *testing.T) {
			doc, records, _ := citedByCapsuleID(t, name)
			claims, err := CheckRecords(doc, records)
			require.NoError(t, err)
			var body *Close
			for _, claim := range claims {
				if claim.Type == TypeClose {
					body = claim.Close
				}
			}
			require.NotNil(t, body)
			assert.Equal(t, state, body.State)
		})
	}

	// A relabelled state is still refused when every record is cited by
	// its Capsule ID.
	doc, records, _ := citedByCapsuleID(t, "neg-close-agreed-relabelled-contested")
	_, err := CheckRecords(doc, records)
	assert.Contains(t, findings(t, err)[0], "asserted AGREED but the cited Close's counterparty links read CONTESTED")
}

func TestCheckRecordsCloseWithheld(t *testing.T) {
	doc, records, digests := citedByCapsuleID(t, "pos-example-org-close-agreed-result")
	closeAt, linkerAt := -1, -1
	for i, record := range records {
		// SAFETY: citedByCapsuleID sets each Payload to recite of a record map, which is a map.
		header := record.Payload.(map[string]interface{})
		if header["book_id"] == "example-org" {
			closeAt = i
		} else {
			linkerAt = i
		}
	}
	require.GreaterOrEqual(t, closeAt, 0)
	require.GreaterOrEqual(t, linkerAt, 0)
	require.Len(t, digests, 2)

	t.Run("a withheld Close cannot have its state recomputed", func(t *testing.T) {
		withheld := append([]Record(nil), records...)
		withheld[closeAt] = Record{Digest: records[closeAt].Digest, Withheld: true}
		_, err := CheckRecords(doc, withheld)
		assert.Equal(t, []string{"claims[1].close.close_ref names a record whose payload is withheld; its state cannot be recomputed"}, findings(t, err))
	})
	t.Run("a withheld linking record makes no link", func(t *testing.T) {
		withheld := append([]Record(nil), records...)
		withheld[linkerAt] = Record{Digest: records[linkerAt].Digest, Withheld: true}
		_, err := CheckRecords(doc, withheld)
		assert.Contains(t, findings(t, err)[0], "asserted AGREED but the cited Close's counterparty links read UNILATERAL")
	})
}

func TestCheckRecordsDuplicateDigests(t *testing.T) {
	doc, records, _ := citedByCapsuleID(t, "pos-example-org-close-contested-result")
	rebutter := records[1]
	// SAFETY: citedByCapsuleID sets each Payload to recite of a record map, which is a map.
	require.Equal(t, "example-org-sor", rebutter.Payload.(map[string]interface{})["book_id"])
	withheld := Record{Digest: rebutter.Digest, Withheld: true}

	t.Run("agreeing entries are one record", func(t *testing.T) {
		_, err := CheckRecords(doc, append(append([]Record(nil), records...), rebutter))
		require.NoError(t, err)
	})
	// A withheld entry never hides a disclosed rebuttal, in either order.
	for _, order := range [][]Record{
		{records[0], rebutter, withheld},
		{records[0], withheld, rebutter},
	} {
		_, err := CheckRecords(doc, order)
		assert.Contains(t, findings(t, err)[0], fmt.Sprintf("are both cited as %s... but disagree on its payload", rebutter.Digest[:12]))
	}
	t.Run("two different disclosed payloads are refused", func(t *testing.T) {
		other := Record{Digest: rebutter.Digest, Payload: map[string]interface{}{"book_id": "example-org-sor"}}
		_, err := CheckRecords(doc, append(append([]Record(nil), records...), other))
		assert.Contains(t, findings(t, err)[0], "but disagree on its payload")
	})
}

// Check keeps its behaviour for records carried directly: a nil map is the
// disclosed object {} (its JSON digest's), never a withheld record.
func TestCheckDirectNilMapIsDisclosed(t *testing.T) {
	direct, digestFindings := directRecords([]map[string]interface{}{nil})
	require.Empty(t, digestFindings)
	require.Len(t, direct, 1)
	assert.False(t, direct[0].Withheld)
	empty, err := canonical.JSONDigest(map[string]interface{}{})
	require.NoError(t, err)
	assert.Equal(t, empty, direct[0].Digest)

	doc, records, _ := citedByCapsuleID(t, "pos-example-org-calibration-result")
	records[1] = Record{Digest: records[1].Digest, Payload: map[string]interface{}(nil)}
	_, err = CheckRecords(doc, records)
	assert.Contains(t, findings(t, err)[0], "a record of kind <nil>; a calibration claim cites only")
}
