// SPDX-License-Identifier: BSD-3-Clause
package registries

import (
	"os"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadAuthoritative(t *testing.T) {
	known, err := LoadAuthoritative()
	require.NoError(t, err)
	assert.True(t, known["effect.type"]["write_order"])
	assert.True(t, known["citation_purpose"]["responds_to"])
}

func TestLoadAuthoritativeMutationIsolation(t *testing.T) {
	r, err := LoadAuthoritative()
	require.NoError(t, err)
	require.True(t, r["effect.type"]["write_order"])
	require.True(t, r["verdict_class"]["executed"])

	delete(r["effect.type"], "write_order")
	r["effect.type"]["injected"] = true
	delete(r, "verdict_class")
	r["injected"] = map[string]bool{"x": true}

	fresh, err := LoadAuthoritative()
	require.NoError(t, err)
	assert.True(t, fresh["effect.type"]["write_order"])
	assert.False(t, fresh["effect.type"]["injected"])
	assert.True(t, fresh["verdict_class"]["executed"])
	_, hasInjected := fresh["injected"]
	assert.False(t, hasInjected)
}

func TestLoadAuthoritativeConcurrent(t *testing.T) {
	const workers = 16
	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			r, err := LoadAuthoritative()
			if !assert.NoError(t, err) {
				return
			}
			assert.True(t, r["effect.type"]["write_order"])
			assert.False(t, r["effect.type"]["injected"])
			assert.True(t, r["verdict_class"]["executed"])
			_, hasInjected := r["injected"]
			assert.False(t, hasInjected)

			delete(r["effect.type"], "write_order")
			r["effect.type"]["injected"] = true
			delete(r, "verdict_class")
			r["injected"] = map[string]bool{"x": true}
		}()
	}
	wg.Wait()

	fresh, err := LoadAuthoritative()
	require.NoError(t, err)
	assert.True(t, fresh["effect.type"]["write_order"])
	assert.False(t, fresh["effect.type"]["injected"])
	assert.True(t, fresh["verdict_class"]["executed"])
	_, hasInjected := fresh["injected"]
	assert.False(t, hasInjected)
}

func BenchmarkLoadAuthoritative(b *testing.B) {
	if _, err := LoadAuthoritative(); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		regs, err := LoadAuthoritative()
		if err != nil {
			b.Fatal(err)
		}
		if len(regs) == 0 {
			b.Fatal("empty registry")
		}
	}
}

func TestEmbeddedAuthoritativeRegistryMatchesSpec(t *testing.T) {
	expected, err := os.ReadFile("../../spec/REGISTRY.md")
	if os.IsNotExist(err) {
		t.Skip("spec/REGISTRY.md is unavailable outside the source checkout")
	}
	require.NoError(t, err)
	assert.Equal(t, expected, authoritativeRegistry, "run go generate ./registries after changing spec/REGISTRY.md")
}
