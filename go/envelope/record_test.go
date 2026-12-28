// SPDX-License-Identifier: BSD-3-Clause
package envelope

import (
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVerifyRecordSignatureRefusals(t *testing.T) {
	verdict, messages := VerifyRecordSignature([]interface{}{})
	require.Equal(t, Invalid, verdict)
	require.NotEmpty(t, messages)

	verdict, messages = VerifyRecordSignature(map[string]interface{}{"capsule_id": "x"})
	require.Equal(t, Unclaimed, verdict)
	require.Empty(t, messages)

	for name, record := range map[string]map[string]interface{}{
		"signature only":            {"signature": "00"},
		"unknown canonicalization":  {"canonicalization_id": "as-transmitted", "signature": "00", "key_id": "00"},
		"non-string algorithm":      {"canonicalization_id": json.Number("4"), "signature": "00", "key_id": "00"},
		"signature not a string":    {"signature": json.Number("1"), "key_id": "00"},
		"signature not hex":         {"signature": "zz", "key_id": "00"},
		"float in the preimage":     {"x": json.Number("1.5"), "signature": "00", "key_id": "00"},
		"envelope does not decode":  {"signature": "00", "key_id": "00"},
		"jcs declared, not decoded": {"canonicalization_id": "jcs", "signature": "d2", "key_id": "00"},
	} {
		verdict, messages := VerifyRecordSignature(record)
		require.Equal(t, Invalid, verdict, name)
		require.NotEmpty(t, messages, name)
	}
}

// mldsaKey is a deterministic ML-DSA signer and its public AKP key.
func mldsaKey(t *testing.T, alg int64, seed byte) (*mldsa.PrivateKey, cosekey.Key) {
	t.Helper()
	params := mldsa.MLDSA65()
	if alg == COSEAlgorithmMLDSA87 {
		params = mldsa.MLDSA87()
	}
	seedBytes := make([]byte, mldsa.PrivateKeySize)
	seedBytes[0] = seed
	private, err := mldsa.NewPrivateKey(params, seedBytes)
	require.NoError(t, err)
	return private, cosekey.Key{Kty: cosekey.KtyAKP, Alg: alg, Pub: private.PublicKey().Bytes()}
}

// mldsaRecord signs a record's own Capsule ID under alg, naming key by the
// kidHash thumbprint in the envelope and the keyIDHash one in key_id.
func mldsaRecord(t *testing.T, private *mldsa.PrivateKey, alg int64, key cosekey.Key, kidHash, keyIDHash crypto.Hash) map[string]interface{} {
	t.Helper()
	record := map[string]interface{}{"canonicalization_id": "jcs", "action_type": "ml-dsa-test"}
	capsuleID, _, err := recordCapsuleID(record)
	require.NoError(t, err)
	payload, err := hex.DecodeString(capsuleID)
	require.NoError(t, err)
	mode, err := cbor.CanonicalEncOptions().EncMode()
	require.NoError(t, err)
	protected, err := mode.Marshal(map[int64]interface{}{1: alg, 3: ContentType, 4: cosekey.Thumbprint(key, kidHash)})
	require.NoError(t, err)
	signature, err := private.SignDeterministic(sigStructure(protected, payload), nil)
	require.NoError(t, err)
	data, err := mode.Marshal(cbor.Tag{Number: 18, Content: []interface{}{protected, map[int64]interface{}{}, payload, signature}})
	require.NoError(t, err)
	record["capsule_id"] = capsuleID
	record["signature"] = hex.EncodeToString(data)
	record["key_id"] = hex.EncodeToString(cosekey.Thumbprint(key, keyIDHash))
	return record
}

// changed returns a copy of record with one member replaced.
func changed(record map[string]interface{}, name, value string) map[string]interface{} {
	out := map[string]interface{}{}
	for k, v := range record {
		out[k] = v
	}
	out[name] = value
	return out
}

// flipLast changes the last byte of a hex string.
func flipLast(t *testing.T, text string) string {
	t.Helper()
	data, err := hex.DecodeString(text)
	require.NoError(t, err)
	data[len(data)-1] ^= 1
	return hex.EncodeToString(data)
}

func TestVerifyRecordSignatureWithKeysMLDSA(t *testing.T) {
	private65, key65 := mldsaKey(t, COSEAlgorithmMLDSA65, 1)
	private87, key87 := mldsaKey(t, COSEAlgorithmMLDSA87, 2)
	_, other := mldsaKey(t, COSEAlgorithmMLDSA65, 3)
	keys := []cosekey.Key{key65, key87}

	for name, record := range map[string]map[string]interface{}{
		"-49":                        mldsaRecord(t, private65, COSEAlgorithmMLDSA65, key65, crypto.SHA256, crypto.SHA256),
		"-50 SHA-256":                mldsaRecord(t, private87, COSEAlgorithmMLDSA87, key87, crypto.SHA256, crypto.SHA256),
		"-50 SHA-384":                mldsaRecord(t, private87, COSEAlgorithmMLDSA87, key87, crypto.SHA384, crypto.SHA384),
		"-50 kid 256, key_id SHA384": mldsaRecord(t, private87, COSEAlgorithmMLDSA87, key87, crypto.SHA256, crypto.SHA384),
		"-50 kid 384, key_id SHA256": mldsaRecord(t, private87, COSEAlgorithmMLDSA87, key87, crypto.SHA384, crypto.SHA256),
	} {
		verdict, messages := VerifyRecordSignatureWithKeys(record, keys)
		assert.Equal(t, Authored, verdict, name)
		assert.Empty(t, messages, name)
	}

	record := mldsaRecord(t, private65, COSEAlgorithmMLDSA65, key65, crypto.SHA256, crypto.SHA256)
	for name, tc := range map[string]struct {
		record  map[string]interface{}
		keys    []cosekey.Key
		message string
	}{
		"-49 with a SHA-384 key_id": {mldsaRecord(t, private65, COSEAlgorithmMLDSA65, key65, crypto.SHA256, crypto.SHA384), keys, "ML-DSA signature"},
		"raw public key as key_id":  {changed(record, "key_id", hex.EncodeToString(key65.Pub)), keys, "ML-DSA signature"},
		"another key's thumbprint": {changed(record, "key_id", hex.EncodeToString(cosekey.Thumbprint(other, crypto.SHA256))),
			append([]cosekey.Key{other}, keys...), "ML-DSA signature"},
		"key_id not hex":   {changed(record, "key_id", "zz"), keys, "malformed"},
		"tampered content": {changed(record, "action_type", "other"), keys, "ML-DSA signature"},
		// SAFETY: mldsaRecord sets signature to a hex string.
		"tampered signature": {changed(record, "signature", flipLast(t, record["signature"].(string))), keys, "ML-DSA signature"},
		// No candidate matches kid, but key_id is known not to name it.
		"unresolved, another key_id of kid's hash": {changed(record, "key_id", hex.EncodeToString(cosekey.Thumbprint(other, crypto.SHA256))),
			nil, "ML-DSA signature"},
		"unresolved, -49 with a SHA-384 key_id": {mldsaRecord(t, private65, COSEAlgorithmMLDSA65, key65, crypto.SHA256, crypto.SHA384), nil, "ML-DSA signature"},
		"unresolved, key_id not a thumbprint":   {changed(record, "key_id", "00"), nil, "ML-DSA signature"},
		"unresolved, key_id not hex":            {changed(record, "key_id", "zz"), nil, "malformed"},
		// -50 whose kid selects the -49 candidate.
		"candidate of another alg": {mldsaRecord(t, private87, COSEAlgorithmMLDSA87, key65, crypto.SHA256, crypto.SHA256),
			keys, "producer envelope key error (envelope_key_mismatch): "},
	} {
		verdict, messages := VerifyRecordSignatureWithKeys(tc.record, tc.keys)
		assert.Equal(t, Invalid, verdict, name)
		require.Len(t, messages, 1, name)
		assert.Contains(t, messages[0], tc.message, name)
	}

	// No candidate matches kid: a check that could not run (AAC -07 Key
	// discovery), never a pass and not a forgery.
	for name, tc := range map[string]struct {
		record map[string]interface{}
		keys   []cosekey.Key
	}{
		"no candidates":              {record, nil},
		"wrong candidate":            {record, []cosekey.Key{other}},
		"tampered signature, no key": {changed(record, "signature", flipLast(t, record["signature"].(string))), nil},
		"-50 kid 256, key_id SHA384": {mldsaRecord(t, private87, COSEAlgorithmMLDSA87, key87, crypto.SHA256, crypto.SHA384), nil},
		"-50 kid 384, key_id SHA256": {mldsaRecord(t, private87, COSEAlgorithmMLDSA87, key87, crypto.SHA384, crypto.SHA256), nil},
	} {
		verdict, messages := VerifyRecordSignatureWithKeys(tc.record, tc.keys)
		assert.Equal(t, Unchecked, verdict, name)
		assert.Equal(t, []string{fmt.Sprintf("capsule_id=%v: producer envelope key not resolved (envelope_key_unresolved): "+
			"no candidate key has the COSE Key Thumbprint in kid", tc.record["capsule_id"])}, messages, name)
		_, signed := RecordSigner(tc.record, tc.keys)
		assert.False(t, signed, name)
	}

	verdict, _ := VerifyRecordSignature(record)
	assert.Equal(t, Unchecked, verdict)
}

// The failure wording for an EdDSA record is the one it had before ML-DSA.
func TestVerifyRecordSignatureEdDSAMessage(t *testing.T) {
	private := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	// SAFETY: ed25519.PrivateKey.Public returns an ed25519.PublicKey.
	public := private.Public().(ed25519.PublicKey)
	record := map[string]interface{}{"canonicalization_id": "jcs", "action_type": "ed25519-test"}
	capsuleID, _, err := recordCapsuleID(record)
	require.NoError(t, err)
	payload, err := hex.DecodeString(capsuleID)
	require.NoError(t, err)
	mode, err := cbor.CanonicalEncOptions().EncMode()
	require.NoError(t, err)
	protected, err := mode.Marshal(map[int64]interface{}{1: COSEAlgorithmEdDSA, 3: ContentType, 4: []byte(public)})
	require.NoError(t, err)
	signature := ed25519.Sign(private, sigStructure(protected, payload))
	data, err := mode.Marshal(cbor.Tag{Number: 18, Content: []interface{}{protected, map[int64]interface{}{}, payload, signature}})
	require.NoError(t, err)
	record["capsule_id"] = capsuleID
	record["signature"] = hex.EncodeToString(data)
	record["key_id"] = hex.EncodeToString(public)

	verdict, messages := VerifyRecordSignature(record)
	require.Equal(t, Authored, verdict, messages)

	verdict, messages = VerifyRecordSignature(changed(record, "action_type", "other"))
	require.Equal(t, Invalid, verdict)
	require.Equal(t, []string{"capsule_id=" + capsuleID + ": self-attested Ed25519 signature does not verify against key_id -- " +
		"content, signature, or key_id was tampered or forged"}, messages)
}
