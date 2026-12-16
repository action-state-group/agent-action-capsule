// SPDX-License-Identifier: BSD-3-Clause
package witness

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
)

// A receipt "signed" by the identity key (R the identity, S = 0) verifies
// over any root under ed25519.Verify alone; it must be refused.
func TestSmallOrderKeyReceiptIsRefused(t *testing.T) {
	identity := make([]byte, 32)
	identity[0] = 1
	forged := append(append([]byte(nil), identity...), make([]byte, 32)...)
	leaf := []byte("any leaf")
	receipt := buildReceipt(t, leaf, receiptSpec{alg: algEdDSA, vds: 1, signature: forged})
	require.True(t, ed25519.Verify(identity, []byte("any message"), forged))
	_, err := VerifyCOSEReceipt(receipt, leaf, ed25519.PublicKey(identity))
	require.Error(t, err)
}

// Alg -19 (Ed25519, RFC 9864) is accepted beside -8 on a receipt, under the
// same Ed25519-only key rule and the same strict check.
func TestReceiptAlgEd25519BesideEdDSA(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	leaf := []byte("leaf")
	for name, alg := range map[string]int64{"-8": algEdDSA, "-19": algEd25519} {
		receipt := buildReceipt(t, leaf, receiptSpec{alg: alg, vds: 1, key: private})
		_, err := VerifyCOSEReceipt(receipt, leaf, public)
		require.NoError(t, err, name)
		_, err = VerifyCOSEReceiptUnder(receipt, leaf, cosekey.Key{Kty: cosekey.KtyOKP, Crv: cosekey.CrvEd25519, Pub: public})
		require.NoError(t, err, name)
	}

	// A malformed signature is refused under -19, as under -8.
	short := buildReceipt(t, leaf, receiptSpec{alg: algEd25519, vds: 1, signature: []byte{1, 2, 3}})
	_, err = VerifyCOSEReceipt(short, leaf, public)
	require.Error(t, err)
	flipped := buildReceipt(t, leaf, receiptSpec{alg: algEd25519, vds: 1, key: private})
	flipped[len(flipped)-1] ^= 1
	_, err = VerifyCOSEReceipt(flipped, leaf, public)
	require.Error(t, err)

	// The strict check runs for -19: a small-order key and a forged
	// signature pass ed25519.Verify alone but are refused.
	identity := make([]byte, 32)
	identity[0] = 1
	forged := append(append([]byte(nil), identity...), make([]byte, 32)...)
	require.True(t, ed25519.Verify(identity, []byte("any message"), forged))
	receipt := buildReceipt(t, leaf, receiptSpec{alg: algEd25519, vds: 1, signature: forged})
	_, err = VerifyCOSEReceipt(receipt, leaf, ed25519.PublicKey(identity))
	require.Error(t, err)
	_, err = VerifyCOSEReceiptUnder(receipt, leaf, cosekey.Key{Kty: cosekey.KtyOKP, Crv: cosekey.CrvEd25519, Pub: identity})
	require.Error(t, err)

	// -19 fixes an Ed25519 key, like -8.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, err = VerifyCOSEReceipt(buildReceipt(t, leaf, receiptSpec{alg: algEd25519, vds: 1, key: private}), leaf, &ecKey.PublicKey)
	require.ErrorContains(t, err, "needs an Ed25519 key")
}
