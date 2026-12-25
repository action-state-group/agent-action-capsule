// SPDX-License-Identifier: BSD-3-Clause
package canonical_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/stretchr/testify/require"
)

func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func TestComputeCapsuleIDRejectsNonFormat4Profiles(t *testing.T) {
	for _, capsule := range []map[string]interface{}{
		{},
		{"format_version": "2"},
		{"format_version": "4"},
	} {
		_, err := canonical.ComputeCapsuleID(capsule)
		require.Error(t, err)
	}
}

func TestJSONDigestCommitsPresentNull(t *testing.T) {
	withNull, err := canonical.JSONDigest(map[string]interface{}{"a": json.Number("1"), "b": nil})
	require.NoError(t, err)
	withoutNull, err := canonical.JSONDigest(map[string]interface{}{"a": json.Number("1")})
	require.NoError(t, err)
	require.NotEqual(t, withoutNull, withNull)
}

func TestComputeCapsuleIDDeclaredJCS(t *testing.T) {
	chain := map[string]interface{}{
		"parent_capsule_id": "parent-a",
		"relation":          "confirms",
	}
	capsule := map[string]interface{}{
		"format_version":      "4",
		"canonicalization_id": canonical.CanonicalizationJCS,
		"capsule_id":          "ignored",
		"chain":               chain,
		"empty":               []interface{}{},
		"kept":                "value",
		"null":                nil,
	}

	got, err := canonical.ComputeCapsuleID(capsule)
	require.NoError(t, err)
	require.Equal(t, digest(`{"canonicalization_id":"jcs","chain":{"parent_capsule_id":"parent-a","relation":"confirms"},"empty":[],"format_version":"4","kept":"value","null":null}`), got)

	chain["parent_capsule_id"] = "parent-b"
	changed, err := canonical.ComputeCapsuleID(capsule)
	require.NoError(t, err)
	require.NotEqual(t, got, changed, "declared jcs identity commits chain")
}

func TestComputeCapsuleIDRejectsInvalidDeclaration(t *testing.T) {
	tests := []struct {
		name  string
		value interface{}
		want  string
	}{
		{name: "withdrawn jcs-n", value: "jcs-n", want: `unsupported canonicalization_id "jcs-n"`},
		{name: "unknown", value: "future-algorithm", want: `unsupported canonicalization_id "future-algorithm"`},
		{name: "empty", value: "", want: `unsupported canonicalization_id ""`},
		{name: "null", value: nil, want: "canonicalization_id must be a string"},
		{name: "number", value: 7, want: "canonicalization_id must be a string"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := canonical.ComputeCapsuleID(map[string]interface{}{
				"format_version":      "4",
				"canonicalization_id": test.value,
			})
			require.EqualError(t, err, test.want)
		})
	}
}

func TestJCSNegativeZeroIsZero(t *testing.T) {
	var v interface{}
	dec := json.NewDecoder(strings.NewReader(`{"a":-0,"b":[0,-0]}`))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	got, err := canonical.JCS(v)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != `{"a":0,"b":[0,0]}` {
		t.Fatalf("JCS(-0) = %s, want negative zero written as 0 (RFC 8785)", got)
	}
}

// A refused number is named by its path from the serialized value.
func TestARefusedNumberNamesItsPath(t *testing.T) {
	for want, value := range map[string]any{
		"float at $.a.b[1]: §5.1 forbids floating-point values in digest-bearing fields": map[string]any{
			"a": map[string]any{"b": []any{json.Number("1"), json.Number("2.5")}},
		},
		// A name that would read as another path, or break the line, is quoted.
		`float at $["a.b"]: §5.1 forbids floating-point values in digest-bearing fields`:  map[string]any{"a.b": json.Number("1.5")},
		`float at $["a[0]"]: §5.1 forbids floating-point values in digest-bearing fields`: map[string]any{"a[0]": json.Number("1.5")},
		`float at $[""]: §5.1 forbids floating-point values in digest-bearing fields`:     map[string]any{"": json.Number("1.5")},
		`float at $["a\nb\u001b\u009b"]: §5.1 forbids floating-point values in digest-bearing fields`: map[string]any{
			"a\nb\x1b\u009b": json.Number("1.5"),
		},
		`float at $["a\u2028b\u2029"]: §5.1 forbids floating-point values in digest-bearing fields`: map[string]any{
			"a\u2028b\u2029": json.Number("1.5"),
		},
		"float at $: §5.1 forbids floating-point values in digest-bearing fields": json.Number("1.5"),
		"unsafe integer at $[0].n: outside ±9007199254740991 (§5.1)": []any{
			map[string]any{"n": json.Number("9007199254740993")},
		},
	} {
		if _, err := canonical.JSONDigest(value); err == nil || err.Error() != want {
			t.Errorf("err = %v; want %q", err, want)
		}
	}
}
