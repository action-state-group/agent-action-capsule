// SPDX-License-Identifier: BSD-3-Clause
package disclosure_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/disclosure"
	"github.com/action-state-group/agent-action-capsule/go/registries"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func policyRoot(t *testing.T) string {
	t.Helper()
	_, filename, _, ok := runtime.Caller(0)
	require.True(t, ok)
	return filepath.Join(filepath.Dir(filename), "..", "..", "vectors", "disclosure-policy")
}

type policyInput struct {
	Capsule   map[string]interface{} `json:"capsule"`
	Record    map[string]interface{} `json:"record"`
	Policy    string                 `json:"policy"`
	Recipient string                 `json:"recipient"`
	// SyntheticNesting replaces a record member with that many nested arrays
	// around null: a text of such a case would itself nest past the limit.
	SyntheticNesting map[string]int `json:"synthetic_nesting"`
}

func nestedArrays(depth int) interface{} {
	var value interface{}
	for i := 0; i < depth; i++ {
		value = []interface{}{value}
	}
	return value
}

func readPolicyCase(t *testing.T, name string) policyInput {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(policyRoot(t), name, "input.json"))
	require.NoError(t, err)
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var input policyInput
	require.NoError(t, decoder.Decode(&input))
	for member, depth := range input.SyntheticNesting {
		input.Record[member] = nestedArrays(depth)
	}
	return input
}

func TestDisclosurePolicyVectors(t *testing.T) {
	root := policyRoot(t)
	manifestData, err := os.ReadFile(filepath.Join(root, "vectors.json"))
	require.NoError(t, err)
	var manifest struct {
		Count int `json:"count"`
		Cases []struct {
			Name string `json:"name"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(manifestData, &manifest))
	require.Equal(t, manifest.Count, len(manifest.Cases))

	for _, item := range manifest.Cases {
		t.Run(item.Name, func(t *testing.T) {
			input := readPolicyCase(t, item.Name)
			expectedData, err := os.ReadFile(filepath.Join(root, item.Name, "expected.json"))
			require.NoError(t, err)
			var expected struct {
				OK        bool     `json:"ok"`
				ErrorCode *string  `json:"error_code"`
				Members   []string `json:"members"`
			}
			require.NoError(t, json.Unmarshal(expectedData, &expected))

			envelope, err := disclosure.BuildFromPolicy(input.Capsule, input.Record, input.Policy, input.Recipient)
			if !expected.OK {
				require.Nil(t, envelope)
				require.NotNil(t, expected.ErrorCode)
				require.Error(t, err)
				code, _, _ := strings.Cut(err.Error(), ":")
				require.Equal(t, *expected.ErrorCode, code)
				return
			}
			require.NoError(t, err)
			// SAFETY: BuildFromPolicy returns disclosures as a map.
			disclosures := envelope["disclosures"].(map[string]interface{})
			members := make([]string, 0, len(disclosures))
			for member, value := range disclosures {
				members = append(members, member)
				require.Equal(t, input.Record[member], value)
			}
			sort.Strings(members)
			require.Equal(t, expected.Members, append([]string{}, members...))
			regs, err := registries.LoadAuthoritative()
			require.NoError(t, err)
			require.True(t, disclosure.Verify(envelope, regs).OK())
		})
	}
}

func TestBuildFromPolicyHoldsBackUnlistedMembers(t *testing.T) {
	input := readPolicyCase(t, "pos-two-recipients-customer")
	envelope, err := disclosure.BuildFromPolicy(input.Capsule, input.Record, input.Policy, "customer")
	require.NoError(t, err)
	// SAFETY: BuildFromPolicy returns disclosures as a map.
	disclosures := envelope["disclosures"].(map[string]interface{})
	assert.Contains(t, disclosures, "agent_output")
	assert.NotContains(t, disclosures, "agent_input")
	assert.Contains(t, input.Record, "agent_input", "the record is not modified")
}

func TestParsePolicyRefusalsAreNotPartialReads(t *testing.T) {
	_, err := disclosure.ParsePolicy(`{"format_version":"1","recipients":{"a":{"disclose":[]}},"x":1}`)
	require.ErrorContains(t, err, disclosure.PolicyMalformed)
	_, err = disclosure.ParsePolicy(`{"format_version":"1","recipients":{"a":{"disclose":[]},"a":{"disclose":[]}}}`)
	require.ErrorContains(t, err, disclosure.PolicyMalformed)
	_, err = disclosure.ParsePolicy(`{"format_version":"1","recipients":` + strings.Repeat("[", 200) + strings.Repeat("]", 200) + `}`)
	require.ErrorContains(t, err, disclosure.PolicyMalformed)
	_, err = disclosure.ParsePolicy("\xef\xbb\xbf" + `{"format_version":"1","recipients":{"a":{"disclose":[]}}}`)
	require.ErrorContains(t, err, disclosure.PolicyMalformed)
	policy, err := disclosure.ParsePolicy(`{"format_version":"1","recipients":{"a":{"disclose":["agent_output"]}}}`)
	require.NoError(t, err)
	require.Equal(t, map[string][]string{"a": {"agent_output"}}, policy)
}
