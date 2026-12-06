// SPDX-License-Identifier: BSD-3-Clause
package disclosure_test

import (
	"encoding/json"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/disclosure"
	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/stretchr/testify/require"
)

const limitsPolicy = `{"format_version":"1","recipients":{"a":{"disclose":["agent_input"]}}}`

// limitsCapsule is the vector Capsule with only the given commitments.
func limitsCapsule(t *testing.T, digests map[string]interface{}) map[string]interface{} {
	t.Helper()
	capsule := readPolicyCase(t, "pos-two-recipients-auditor").Capsule
	compute := capsule["model_attestation"].(map[string]interface{})["compute_attestation"].(map[string]interface{})
	delete(compute, "agent_input_digest")
	delete(compute, "agent_output_digest")
	for key, value := range digests {
		digest, err := canonical.JSONDigest(value)
		require.NoError(t, err)
		compute[key] = digest
	}
	return capsule
}

func readBack(t *testing.T, value interface{}) error {
	t.Helper()
	text, err := json.Marshal(value)
	require.NoError(t, err)
	_, err = evidencerequest.DecodeJSON(text)
	return err
}

func TestAcceptedBoundaryEnvelopeIsReadBackByTheStrictReader(t *testing.T) {
	preimage := nestedArrays(126)
	capsule := limitsCapsule(t, map[string]interface{}{"agent_input_digest": preimage})
	envelope, err := disclosure.Build(capsule, map[string]interface{}{"agent_input": preimage})
	require.NoError(t, err)
	require.NoError(t, readBack(t, envelope))
	viaPolicy, err := disclosure.BuildFromPolicy(capsule, map[string]interface{}{"agent_input": preimage}, limitsPolicy, "a")
	require.NoError(t, err)
	require.NoError(t, readBack(t, viaPolicy))
}

func TestOneLevelDeeperIsRefused(t *testing.T) {
	preimage := nestedArrays(127)
	capsule := limitsCapsule(t, map[string]interface{}{"agent_input_digest": preimage})
	_, err := disclosure.Build(capsule, map[string]interface{}{"agent_input": preimage})
	require.EqualError(t, err, "disclosure_mismatch: agent_input")
	_, err = disclosure.BuildFromPolicy(capsule, map[string]interface{}{"agent_input": preimage}, limitsPolicy, "a")
	require.EqualError(t, err, "disclosure_mismatch: agent_input")
	require.Error(t, readBack(t, map[string]interface{}{"capsule": capsule, "disclosures": map[string]interface{}{"agent_input": preimage}}))
}

func deeperCapsule(t *testing.T, depth int, wrap func(interface{}) interface{}) map[string]interface{} {
	t.Helper()
	capsule := limitsCapsule(t, map[string]interface{}{"agent_input_digest": nil})
	var value interface{}
	for i := 0; i < depth-1; i++ {
		value = wrap(value)
	}
	capsule["extra"] = value
	return capsule
}

func TestCapsuleDepthBoundaryIs127(t *testing.T) {
	slice := func(v interface{}) interface{} { return []interface{}{v} }
	array := func(v interface{}) interface{} { return [1]interface{}{v} }
	for name, wrap := range map[string]func(interface{}) interface{}{"slice": slice, "array": array} {
		t.Run(name, func(t *testing.T) {
			envelope, err := disclosure.Build(deeperCapsule(t, 127, wrap), map[string]interface{}{})
			require.NoError(t, err)
			require.NoError(t, readBack(t, envelope))
			for _, disclosures := range []map[string]interface{}{{}, {"agent_input": nil}} {
				_, err = disclosure.Build(deeperCapsule(t, 128, wrap), disclosures)
				require.EqualError(t, err, "disclosure_mismatch: capsule")
			}
		})
	}
}

func TestFirstRefusalIsInSortedOrder(t *testing.T) {
	deep := nestedArrays(127)
	capsule := limitsCapsule(t, map[string]interface{}{"agent_input_digest": deep})
	// agent_input is too deep, agent_output has no commitment; sorted order names agent_input.
	for i := 0; i < 20; i++ {
		_, err := disclosure.Build(capsule, map[string]interface{}{"agent_output": nil, "agent_input": deep})
		require.EqualError(t, err, "disclosure_mismatch: agent_input")
	}
	_, err := disclosure.Build(limitsCapsule(t, map[string]interface{}{"agent_output_digest": nil}),
		map[string]interface{}{"agent_output": nil, "agent_input": nil})
	require.EqualError(t, err, "disclosure_no_committed_digest: agent_input")
}

func TestCapsuleDepthIsCheckedAfterEveryMember(t *testing.T) {
	capsule := deeperCapsule(t, 128, func(v interface{}) interface{} { return []interface{}{v} })
	policy := `{"format_version":"1","recipients":{"a":{"disclose":["agent_input","agent_output"]}}}`
	_, err := disclosure.BuildFromPolicy(capsule, map[string]interface{}{"agent_input": nil, "agent_output": nil}, policy, "a")
	require.EqualError(t, err, "disclosure_no_committed_digest: agent_output")
}

func TestLongIntegerInAPolicyDoesNotReorderTheRefusals(t *testing.T) {
	digits := make([]byte, 4301)
	for i := range digits {
		digits[i] = '9'
	}
	first := `{"format_version":"1","recipients":{"a":{"disclose":["secret"]},"b":{"disclose":[` + string(digits) + `]}}}`
	_, err := disclosure.BuildFromPolicy(limitsCapsule(t, nil), map[string]interface{}{}, first, "a")
	require.EqualError(t, err, "disclosure_ineligible_field: secret")
	alone := `{"format_version":"1","recipients":{"a":{"disclose":[` + string(digits) + `]}}}`
	_, err = disclosure.BuildFromPolicy(limitsCapsule(t, nil), map[string]interface{}{}, alone, "a")
	require.ErrorContains(t, err, "policy_malformed")
}

func TestAPreimageThatCannotBeSerializedIsRefused(t *testing.T) {
	// "01" is not a JSON number; the digest reads the token, Marshal refuses it.
	preimage := []interface{}{json.Number("01")}
	capsule := limitsCapsule(t, map[string]interface{}{"agent_input_digest": preimage})
	_, err := disclosure.Build(capsule, map[string]interface{}{"agent_input": preimage})
	require.EqualError(t, err, "disclosure_mismatch: agent_input")
}

func TestANilSliceIsNotALevel(t *testing.T) {
	// 126 arrays around a nil slice are written as 126 arrays around null.
	var inner interface{} = []interface{}(nil)
	capsule := deeperCapsule(t, 1, func(v interface{}) interface{} { return v })
	for i := 0; i < 126; i++ {
		inner = []interface{}{inner}
	}
	capsule["extra"] = inner // the Capsule sits one level below the envelope: 127 levels in all
	envelope, err := disclosure.Build(capsule, map[string]interface{}{})
	require.NoError(t, err)
	require.NoError(t, readBack(t, envelope))
}
