// SPDX-License-Identifier: BSD-3-Clause
package verify_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/registries"
	"github.com/action-state-group/agent-action-capsule/go/verify"
	"github.com/stretchr/testify/require"
)

func loadCapsuleForBench(b *testing.B, vector string) map[string]interface{} {
	b.Helper()
	_, filename, _, ok := runtime.Caller(0)
	if !ok {
		b.Fatal("runtime.Caller failed")
	}
	path := filepath.Join(filepath.Dir(filename), "..", "..", "vectors/capsule", vector, "input.json")
	data, err := os.ReadFile(path)
	if err != nil {
		b.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var capsule map[string]interface{}
	if err := decoder.Decode(&capsule); err != nil {
		b.Fatal(err)
	}
	return capsule
}

func TestVerifyNilRegistriesIsolatedFromLoadAuthoritativeMutation(t *testing.T) {
	capsule := loadCapsule(t, "pos-executed-confirmed")
	// Warm verify's cached default registry so the mutation test also covers
	// isolation after initialization, not only before it.
	initial := verify.Verify(capsule, nil, nil)
	require.True(t, initial.OK, initial.Findings)
	require.Empty(t, initial.Findings)

	regs, err := registries.LoadAuthoritative()
	require.NoError(t, err)
	delete(regs["effect.type"], "write_order")
	delete(regs["effect_attestation"], "gate_executed")
	delete(regs["disposition.decision"], "accept")
	delete(regs, "verdict_class")
	regs["injected"] = map[string]bool{"x": true}

	result := verify.Verify(capsule, nil, nil)
	require.True(t, result.OK, result.Findings)
	require.Empty(t, result.Findings)
}

func BenchmarkVerifyNilRegistries(b *testing.B) {
	capsule := loadCapsuleForBench(b, "pos-executed-confirmed")
	if res := verify.Verify(capsule, nil, nil); !res.OK {
		b.Fatalf("expected OK, got %+v", res.Findings)
	}
	b.ReportAllocs()
	for b.Loop() {
		res := verify.Verify(capsule, nil, nil)
		if !res.OK {
			b.Fatalf("expected OK, got %+v", res.Findings)
		}
	}
}
