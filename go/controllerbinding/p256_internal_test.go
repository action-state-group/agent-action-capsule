// SPDX-License-Identifier: BSD-3-Clause

package controllerbinding

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDecodeP256NeverReducesX checks the decoder itself, apart from any
// signature: x = 5 is on P-256, and x = p + 5, which reduced mod p is 5, is
// refused (CB §4.1, SEC 1 §2.3.4).
func TestDecodeP256NeverReducesX(t *testing.T) {
	five, err := hex.DecodeString("020000000000000000000000000000000000000000000000000000000000000005")
	require.NoError(t, err)
	x, _ := decodeP256(five)
	require.NotNil(t, x)
	assert.Equal(t, int64(5), x.Int64())

	reduced, err := hex.DecodeString("02ffffffff00000001000000000000000000000001000000000000000000000004")
	require.NoError(t, err)
	x, _ = decodeP256(reduced)
	assert.Nil(t, x, "x >= p")
}
