// SPDX-License-Identifier: BSD-3-Clause
package verify_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/registries"
	"github.com/action-state-group/agent-action-capsule/go/verify"
	"github.com/stretchr/testify/require"
)

func loadCapsule(t *testing.T, vector string) map[string]interface{} {
	t.Helper()
	_, filename, _, ok := runtime.Caller(0)
	require.True(t, ok)
	path := filepath.Join(filepath.Dir(filename), "..", "..", "vectors/capsule", vector, "input.json")
	data, err := os.ReadFile(path)
	require.NoError(t, err)

	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var capsule map[string]interface{}
	require.NoError(t, decoder.Decode(&capsule))
	return capsule
}

func TestCurrentSpecVersionIs05(t *testing.T) {
	require.Equal(t, "draft-mih-scitt-agent-action-capsule-05", verify.CurrentSpecVersion)
}

// TestSpecVersionSelectsNoAlgorithm: the committed -04 vector and its -05 twin
// differ only in spec_version, and both verify (draft -05, "Identity and parties").
func TestSpecVersionSelectsNoAlgorithm(t *testing.T) {
	v04 := loadCapsule(t, "pos-v4-jcs-chain-committed")
	v05 := loadCapsule(t, "pos-v05-spec-version-chain-committed")
	// SAFETY: both committed vectors state spec_version as a string.
	require.Equal(t, verify.AcceptedSpecVersions, []string{v04["spec_version"].(string), v05["spec_version"].(string)})
	for _, capsule := range []map[string]interface{}{v04, v05} {
		result := verify.Verify(capsule, nil, nil)
		require.True(t, result.OK, result.Findings)
		require.NotNil(t, result.CapsuleID)
		require.Equal(t, capsule["capsule_id"], *result.CapsuleID)
	}
	require.NotEqual(t, v04["capsule_id"], v05["capsule_id"])
}

// TestUnrecognizedSpecVersionIsNotARejection: an unrecognized spec_version is
// informational, never by itself a reason to reject.
func TestUnrecognizedSpecVersionIsNotARejection(t *testing.T) {
	capsule := loadCapsule(t, "pos-v05-spec-version-chain-committed")
	capsule["spec_version"] = "not-a-published-revision"
	delete(capsule, "capsule_id")
	capsuleID, err := canonical.ComputeCapsuleID(capsule)
	require.NoError(t, err)
	capsule["capsule_id"] = capsuleID
	result := verify.Verify(capsule, nil, nil)
	require.True(t, result.OK, result.Findings)
	for _, finding := range result.Findings {
		require.NotEqual(t, "error", finding.Severity, finding)
	}
}

func TestVerifyDeclaredJCSCommitsChain(t *testing.T) {
	capsule := loadCapsule(t, "pos-executed-confirmed")
	capsule["spec_version"] = verify.CurrentSpecVersion
	capsule["format_version"] = "4"
	capsule["canonicalization_id"] = canonical.CanonicalizationJCS
	chain := map[string]interface{}{
		"parent_capsule_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"relation":          "confirms",
	}
	capsule["chain"] = chain
	assurance, ok := capsule["assurance"].(map[string]interface{})
	require.True(t, ok)
	assurance["ledger_mode"] = "chained"
	capsuleID, err := canonical.ComputeCapsuleID(capsule)
	require.NoError(t, err)
	capsule["capsule_id"] = capsuleID

	result := verify.Verify(capsule, nil, nil)
	require.True(t, result.OK, result.Findings)
	require.NotNil(t, result.CapsuleID)
	require.Equal(t, capsuleID, *result.CapsuleID)

	chain["relation"] = "supersedes"
	tampered := verify.Verify(capsule, nil, nil)
	require.False(t, tampered.OK)
	require.Contains(t, findingCodes(tampered), "capsule_id_mismatch")
}

func TestVerifyRejectsUnsupportedCanonicalizationID(t *testing.T) {
	for _, algorithm := range []string{"jcs-n", "future-algorithm"} {
		t.Run(algorithm, func(t *testing.T) {
			capsule := loadCapsule(t, "pos-executed-confirmed")
			capsule["spec_version"] = "draft-mih-scitt-agent-action-capsule-04"
			capsule["format_version"] = "4"
			capsule["canonicalization_id"] = algorithm

			result := verify.Verify(capsule, nil, nil)
			require.False(t, result.OK)
			require.NotContains(t, findingCodes(result), "capsule_id_uncomputable")
			require.Nil(t, result.CapsuleID)
		})
	}
}

func TestVerifyCanonicalizationProfileMatrix(t *testing.T) {
	tests := []struct {
		name          string
		formatVersion string
		declaration   interface{}
		declared      bool
		wantCode      string
	}{
		{name: "format 4 missing", formatVersion: "4", wantCode: "canonicalization_id_missing"},
		{name: "format 4 withdrawn", formatVersion: "4", declaration: "jcs-n", declared: true, wantCode: "canonicalization_profile_mismatch"},
		{name: "format 4 unknown", formatVersion: "4", declaration: "future-algorithm", declared: true, wantCode: "canonicalization_profile_mismatch"},
		{name: "format 4 non-string", formatVersion: "4", declaration: json.Number("7"), declared: true, wantCode: "canonicalization_id_not_string"},
		{name: "format 3 unsupported", formatVersion: "3", declaration: "jcs", declared: true, wantCode: "unsupported_format_version"},
		{name: "format 2 declared", formatVersion: "2", declaration: "jcs", declared: true, wantCode: "unsupported_format_version"},
		{name: "format 2 null declaration", formatVersion: "2", declaration: nil, declared: true, wantCode: "unsupported_format_version"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			capsule := loadCapsule(t, "pos-executed-confirmed")
			capsule["format_version"] = test.formatVersion
			if test.formatVersion == "4" {
				capsule["spec_version"] = "draft-mih-scitt-agent-action-capsule-04"
			}
			if test.declared {
				capsule["canonicalization_id"] = test.declaration
			} else {
				delete(capsule, "canonicalization_id")
			}

			result := verify.Verify(capsule, nil, nil)
			require.False(t, result.OK)
			require.Contains(t, findingCodes(result), test.wantCode)
			require.NotContains(t, findingCodes(result), "capsule_id_uncomputable")
			require.Nil(t, result.CapsuleID)
		})
	}
}

func findingCodes(result verify.VerificationResult) []string {
	codes := make([]string, 0, len(result.Findings))
	for _, finding := range result.Findings {
		codes = append(codes, finding.Code)
	}
	return codes
}

func TestDecodeCapsuleJSONRejectsWhatEncodingJSONWouldRepair(t *testing.T) {
	value, err := verify.DecodeCapsuleJSON([]byte(" {\"a\":1} \n"))
	require.NoError(t, err)
	require.Equal(t, map[string]interface{}{"a": json.Number("1")}, value)
	for _, text := range []string{
		`{"a":1} trailing`,
		`{"a":1}{"b":2}`,
		`{"a":"\ud800"}`,
		"{\"a\":\"\xff\"}",
	} {
		_, err := verify.DecodeCapsuleJSON([]byte(text))
		require.Error(t, err, text)
	}
}

// The seeded domain and provenance values are the ones of REGISTRY §8 and §9,
// and each of them, like a private one, gives no finding.
func TestDomainAndProvenanceValuesMirrorTheRegistry(t *testing.T) {
	registry, err := os.ReadFile(filepath.Join("..", "..", "spec", "REGISTRY.md"))
	require.NoError(t, err)
	for field, seeded := range map[string][]string{"domain": registries.DomainValues, "provenance": registries.ProvenanceValues} {
		_, section, found := strings.Cut(string(registry), ". `"+field+"`\n")
		require.True(t, found)
		section, _, _ = strings.Cut(section, "\n## ")
		var rows []string
		for _, line := range strings.Split(section, "\n") {
			if value, ok := strings.CutPrefix(line, "| `"); ok {
				value, _, _ = strings.Cut(value, "`")
				rows = append(rows, value)
			}
		}
		require.Equal(t, rows, seeded)
		for value, want := range map[string]int{seeded[0]: 0, "x-private": 0, "elsewhere": 1} {
			capsule := loadCapsule(t, "pos-unknown-domain")
			delete(capsule, "domain")
			capsule[field] = value
			id, err := canonical.ComputeCapsuleID(capsule)
			require.NoError(t, err)
			capsule["capsule_id"] = id
			result := verify.Verify(capsule, nil, nil)
			require.True(t, result.OK)
			count := 0
			for _, finding := range result.Findings {
				if finding.Code == field+"_unknown_value" {
					count++
				}
			}
			require.Equal(t, want, count, "%s %s", field, value)
		}
	}
}
