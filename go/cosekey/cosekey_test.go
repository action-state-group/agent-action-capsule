// SPDX-License-Identifier: BSD-3-Clause

package cosekey

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/internal/ed25519strict/ed25519stricttest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type rfcKey struct {
	Alg  int64  `json:"alg"`
	Seed string `json:"seed"`
	Pub  string `json:"pub"`
	Kid  string `json:"kid"`
}

func loadRFCKeys(t *testing.T) []rfcKey {
	t.Helper()
	data, err := os.ReadFile("testdata/rfc9964-a2-keys.json")
	require.NoError(t, err)
	var file struct {
		Keys []rfcKey `json:"keys"`
	}
	require.NoError(t, json.Unmarshal(data, &file))
	require.Len(t, file.Keys, 2)
	return file.Keys
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

// The RFC 9964 examples give each key's kid as its SHA-256 COSE Key
// Thumbprint, so they are an oracle for Thumbprint independent of this code.
func TestThumbprintMatchesRFC9964Examples(t *testing.T) {
	for _, example := range loadRFCKeys(t) {
		key := Key{Kty: KtyAKP, Alg: example.Alg, Pub: mustHex(t, example.Pub)}
		assert.Equal(t, example.Kid, hex.EncodeToString(Thumbprint(key, crypto.SHA256)), "alg %d", example.Alg)

		// The seed regenerates the same public key with Go's crypto/mldsa.
		params := mldsa.MLDSA65()
		if example.Alg == AlgMLDSA87 {
			params = mldsa.MLDSA87()
		}
		private, err := mldsa.NewPrivateKey(params, mustHex(t, example.Seed))
		require.NoError(t, err)
		assert.Equal(t, example.Pub, hex.EncodeToString(private.PublicKey().Bytes()))
	}
}

func TestThumbprintHashFollowsKidLength(t *testing.T) {
	example := loadRFCKeys(t)[1]
	key := Key{Kty: KtyAKP, Alg: example.Alg, Pub: mustHex(t, example.Pub)}
	assert.Len(t, Thumbprint(key, crypto.SHA384), 48)
	assert.Equal(t, crypto.SHA256, ThumbprintHash(make([]byte, 32)))
	assert.Equal(t, crypto.SHA384, ThumbprintHash(make([]byte, 48)))
	assert.Equal(t, crypto.Hash(0), ThumbprintHash(make([]byte, 64)))

	selected, found := Select(Thumbprint(key, crypto.SHA384), []Key{key})
	assert.True(t, found)
	assert.Equal(t, key.Alg, selected.Alg)
	_, found = Select(Thumbprint(key, crypto.SHA384)[:47], []Key{key})
	assert.False(t, found)
}

func encodeKey(entries ...interface{}) []byte {
	out := appendHead(nil, 0xa0, uint64(len(entries)/2))
	for i := 0; i < len(entries); i += 2 {
		// SAFETY: every caller passes an untyped integer constant, an int, as each label.
		out = appendInt(out, int64(entries[i].(int)))
		switch v := entries[i+1].(type) {
		case int:
			out = appendInt(out, int64(v))
		case []byte:
			out = appendBytes(out, v)
		}
	}
	return out
}

func TestParse(t *testing.T) {
	example := loadRFCKeys(t)[0]
	pub := mustHex(t, example.Pub)

	key, err := Parse(encodeKey(1, 7, 3, -49, -1, pub))
	require.NoError(t, err)
	assert.Equal(t, Key{Kty: KtyAKP, Alg: AlgMLDSA65, Pub: pub}, key)

	edPub := make([]byte, ed25519.PublicKeySize)
	key, err = Parse(encodeKey(1, 1, -1, 6, -2, edPub))
	require.NoError(t, err)
	assert.Equal(t, Key{Kty: KtyOKP, Crv: CrvEd25519, Pub: edPub}, key)

	// An OKP key may carry alg -8 or -19, and either verifies under both.
	for _, alg := range []int64{AlgEdDSA, AlgEd25519} {
		key, err = Parse(encodeKey(1, 1, 3, int(alg), -1, 6, -2, edPub))
		require.NoError(t, err)
		assert.Equal(t, Key{Kty: KtyOKP, Alg: alg, Crv: CrvEd25519, Pub: edPub}, key)
	}
	_, err = Parse(encodeKey(1, 1, 3, -7, -1, 6, -2, edPub))
	assert.Error(t, err, "OKP with ES256")

	refused := map[string][]byte{
		"AKP private seed":         encodeKey(1, 7, 3, -49, -1, pub, -2, make([]byte, 32)),
		"AKP pub of the wrong alg": encodeKey(1, 7, 3, -50, -1, pub),
		"AKP ML-DSA-44":            encodeKey(1, 7, 3, -48, -1, pub),
		"AKP without alg":          encodeKey(1, 7, -1, pub),
		"OKP private d":            encodeKey(1, 1, -1, 6, -2, edPub, -4, make([]byte, 32)),
		"OKP X25519":               encodeKey(1, 1, -1, 4, -2, edPub),
		"OKP with an ML-DSA alg":   encodeKey(1, 1, 3, -49, -1, 6, -2, edPub),
		"EC2":                      encodeKey(1, 2, -1, 1),
		"not a map":                {0x80},
		"empty":                    nil,
	}
	for name, data := range refused {
		_, err := Parse(data)
		assert.Error(t, err, name)
	}
}

func TestVerifyHoldsAlgToKeyType(t *testing.T) {
	example := loadRFCKeys(t)[0]
	private, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), mustHex(t, example.Seed))
	require.NoError(t, err)
	message := []byte("message")
	signature, err := private.SignDeterministic(message, nil)
	require.NoError(t, err)
	key := Key{Kty: KtyAKP, Alg: AlgMLDSA65, Pub: private.PublicKey().Bytes()}

	assert.True(t, Verify(key, AlgMLDSA65, message, signature))
	assert.False(t, Verify(key, AlgMLDSA87, message, signature), "alg other than the key's")
	assert.False(t, Verify(key, AlgEdDSA, message, signature), "EdDSA under an AKP key")
	assert.False(t, Verify(key, AlgMLDSA65, message, signature[:len(signature)-1]), "truncated")
	assert.False(t, Verify(key, AlgMLDSA65, []byte("other"), signature), "other message")
	okp := Key{Kty: KtyOKP, Crv: CrvEd25519, Pub: make([]byte, 32)}
	assert.False(t, Verify(okp, AlgMLDSA65, message, signature), "ML-DSA under an OKP key")
	short := Key{Kty: KtyOKP, Crv: CrvEd25519, Pub: make([]byte, 31)}
	assert.NotPanics(t, func() { assert.False(t, Verify(short, AlgEdDSA, message, make([]byte, 64))) }, "31-byte OKP key")
	shortAKP := Key{Kty: KtyAKP, Alg: AlgMLDSA65, Pub: key.Pub[:100]}
	assert.NotPanics(t, func() { assert.False(t, Verify(shortAKP, AlgMLDSA65, message, signature)) }, "short AKP pub")
}

// #322: a small-order Ed25519 key, in any encoding, verifies a forged
// signature over any message under the cofactorless equation, so Verify
// refuses the key itself.
func TestVerifyRefusesSmallOrderEd25519Key(t *testing.T) {
	forgery := ed25519stricttest.IdentityKeyForgery()
	for name, pub := range map[string][]byte{
		"identity":           ed25519stricttest.IdentityKey,
		"identity y = p + 1": append([]byte{0xee}, append(bytes.Repeat([]byte{0xff}, 30), 0x7f)...),
		"order 4 y = 0":      make([]byte, 32),
		"order 4 y = p":      append([]byte{0xed}, append(bytes.Repeat([]byte{0xff}, 30), 0x7f)...),
		"order 2 y = p - 1":  append([]byte{0xec}, append(bytes.Repeat([]byte{0xff}, 30), 0x7f)...),
		"identity, sign bit": append(append([]byte{1}, make([]byte, 30)...), 0x80),
	} {
		key := Key{Kty: KtyOKP, Crv: CrvEd25519, Alg: AlgEdDSA, Pub: pub}
		assert.False(t, Verify(key, AlgEdDSA, []byte("any message"), forgery), name)
	}
	seed := bytes.Repeat([]byte{7}, ed25519.SeedSize)
	private := ed25519.NewKeyFromSeed(seed)
	// SAFETY: ed25519.PrivateKey.Public returns an ed25519.PublicKey.
	key := Key{Kty: KtyOKP, Crv: CrvEd25519, Alg: AlgEdDSA, Pub: private.Public().(ed25519.PublicKey)}
	assert.True(t, Verify(key, AlgEdDSA, []byte("m"), ed25519.Sign(private, []byte("m"))))
}

func TestVerifyEd25519BesideEdDSA(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	message := []byte("message")
	signature := ed25519.Sign(private, message)
	key := Key{Kty: KtyOKP, Crv: CrvEd25519, Pub: public}
	for _, alg := range []int64{AlgEdDSA, AlgEd25519} {
		assert.True(t, Verify(key, alg, message, signature), alg)
		assert.False(t, Verify(key, alg, message, signature[:63]), "truncated")
		assert.False(t, Verify(key, alg, []byte("other"), signature), "other message")
	}
	assert.Equal(t, ed25519.SignatureSize, SignatureSize(AlgEd25519))
}
