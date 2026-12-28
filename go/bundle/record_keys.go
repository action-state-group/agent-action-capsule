// SPDX-License-Identifier: BSD-3-Clause

package bundle

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/hex"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/action-state-group/agent-action-capsule/go/envelope"
)

// RecordKeysKind is the extension that carries the ML-DSA public keys a
// Bundle's record signatures name (Bundle -05, "The record-keys/v1
// Extension").
const RecordKeysKind = "record-keys/v1"

const maxRecordKeys = 16

// The longest hex a carried key (an ML-DSA-87 COSE_Key) and a Producer
// Envelope (8192 octets) can be: nothing longer is decoded here.
const (
	maxRecordKeyHex = 2 * (2592 + 16)
	maxEnvelopeHex  = 2 * 8192
)

// Key sources of a record signature verified under an ML-DSA key.
const (
	KeyFromCaller = "caller"
	KeyFromBundle = "bundle"
)

// IgnoredKey is an entry of a record-keys/v1 block that was not used: its
// index in cose_keys and "malformed", "duplicate" or "unnamed".
type IgnoredKey struct {
	Index  int
	Reason string
}

// RecordKeys is what a record-keys/v1 block held that was not used. The block
// never fails a record or the Bundle.
type RecordKeys struct {
	// MalformedBlock is a block that is not an object with an array cose_keys
	// of one to 16 entries; nothing in it is read.
	MalformedBlock bool
	Ignored        []IgnoredKey
}

// recordKeys reads bundle's record-keys/v1 block: the keys a record's
// signature selects, and what was ignored. The report is nil when the Bundle
// carries no such block.
func recordKeys(b bundleObject) ([]cosekey.Key, *RecordKeys) {
	blocks, _ := b.raw["extensions"].(map[string]interface{})
	raw, present := blocks[RecordKeysKind]
	if !present {
		return nil, nil
	}
	block, _ := raw.(map[string]interface{})
	entries, _ := block["cose_keys"].([]interface{})
	if len(entries) == 0 || len(entries) > maxRecordKeys {
		return nil, &RecordKeys{MalformedBlock: true}
	}
	report := &RecordKeys{}
	seen := map[string]bool{}
	var keys []cosekey.Key
	records, _ := b.raw["records"].([]interface{})
	for i, entry := range entries {
		key, data, ok := carriedKey(entry)
		switch {
		case !ok:
			report.Ignored = append(report.Ignored, IgnoredKey{i, "malformed"})
		case seen[string(data)]:
			report.Ignored = append(report.Ignored, IgnoredKey{i, "duplicate"})
		case !named(key, records):
			report.Ignored = append(report.Ignored, IgnoredKey{i, "unnamed"})
		default:
			keys = append(keys, key)
		}
		if ok {
			seen[string(data)] = true
		}
	}
	return keys, report
}

// carriedKey is an entry that is the lowercase hex of an ML-DSA-65 or
// ML-DSA-87 public COSE_Key holding exactly kty, alg and pub, in the core
// deterministic encoding.
func carriedKey(entry interface{}) (cosekey.Key, []byte, bool) {
	text, _ := entry.(string)
	if len(text) > maxRecordKeyHex {
		return cosekey.Key{}, nil, false
	}
	data, err := hex.DecodeString(text)
	if err != nil || text == "" || hex.EncodeToString(data) != text {
		return cosekey.Key{}, nil, false
	}
	key, err := cosekey.Parse(data)
	if err != nil || key.Kty != cosekey.KtyAKP || cosekey.PublicKeySize(key.Alg) != len(key.Pub) ||
		(key.Alg != envelope.COSEAlgorithmMLDSA65 && key.Alg != envelope.COSEAlgorithmMLDSA87) {
		return cosekey.Key{}, nil, false
	}
	// The thumbprint is over the deterministic kty, alg, pub encoding, so an
	// entry holding anything else does not hash to it.
	if sum := sha256.Sum256(data); !bytes.Equal(sum[:], cosekey.Thumbprint(key, crypto.SHA256)) {
		return cosekey.Key{}, nil, false
	}
	return key, data, true
}

// selects reports whether the envelope of record names key: its kid is key's
// thumbprint in the hash kid's length selects, and its alg is key's.
func selects(key cosekey.Key, record interface{}) bool {
	kid, alg, ok := recordKID(record)
	if !ok || alg != key.Alg {
		return false
	}
	hash := cosekey.ThumbprintHash(kid)
	return hash != 0 && bytes.Equal(cosekey.Thumbprint(key, hash), kid)
}

func recordKID(record interface{}) ([]byte, int64, bool) {
	object, _ := record.(map[string]interface{})
	text, _ := object["signature"].(string)
	if len(text) > maxEnvelopeHex {
		return nil, 0, false
	}
	data, err := hex.DecodeString(text)
	if err != nil {
		return nil, 0, false
	}
	alg, known := envelope.ProtectedAlg(data)
	kid := envelope.ProtectedKID(data)
	return kid, alg, known && kid != nil
}

func named(key cosekey.Key, records []interface{}) bool {
	for _, record := range records {
		if selects(key, record) {
			return true
		}
	}
	return false
}

// gradeWithRecordKeys grades record under the caller's keys, adding a carried
// key only when the caller has none for the envelope's kid. source says where
// the ML-DSA key of an authored record came from, and is empty otherwise.
func gradeWithRecordKeys(record map[string]interface{}, caller, carried []cosekey.Key) (verdict string, messages []string, source string) { //nolint:antislop // a record as decoded: its envelope is checked against the whole record
	candidates, from := caller, KeyFromCaller
	kid, alg, ok := recordKID(record)
	// Only an ML-DSA kid is a thumbprint a key has to be matched to.
	if ok && alg != envelope.COSEAlgorithmEdDSA {
		if _, found := cosekey.Select(kid, caller); !found {
			for _, key := range carried {
				if selects(key, record) {
					candidates, from = append(append([]cosekey.Key(nil), caller...), key), KeyFromBundle
					break
				}
			}
		}
	}
	verdict, messages = envelope.VerifyRecordSignatureWithKeys(record, candidates)
	// Authored means the envelope verified under its protected alg.
	if verdict == envelope.Authored && alg != envelope.COSEAlgorithmEdDSA {
		source = from
	}
	return verdict, messages, source
}

// addRecordKeys adds record-keys/v1 to bundle: each of the caller's ML-DSA
// keys that a carried record's signature names, once, in the order the records
// first name them. No block when none is named. Past maxRecordKeys the rest
// are left out and their kids returned: a reader treats their records as it
// does with no block.
func addRecordKeys(bundle map[string]interface{}, candidates []cosekey.Key) (leftOut []string) { //nolint:antislop // the Bundle being built, to which this adds an extension block
	records, _ := bundle["records"].([]interface{})
	var entries []interface{}
	seen := map[string]bool{}
	for _, record := range records {
		kid, alg, ok := recordKID(record)
		if !ok || alg == envelope.COSEAlgorithmEdDSA {
			continue
		}
		key, found := cosekey.Select(kid, candidates)
		if !found || key.Kty != cosekey.KtyAKP || key.Alg != alg {
			continue
		}
		text := hex.EncodeToString(akpKey(key))
		if seen[text] {
			continue
		}
		seen[text] = true
		if len(entries) < maxRecordKeys {
			entries = append(entries, text)
			continue
		}
		leftOut = append(leftOut, hex.EncodeToString(kid))
	}
	if len(entries) == 0 {
		return nil
	}
	extensions, _ := bundle["extensions"].(map[string]interface{})
	if extensions == nil {
		extensions = map[string]interface{}{}
		bundle["extensions"] = extensions
	}
	extensions[RecordKeysKind] = map[string]interface{}{"cose_keys": entries}
	return leftOut
}

// akpKey is the deterministically encoded COSE_Key of an ML-DSA public key,
// holding exactly kty, alg and pub: the octets its thumbprint is computed over.
func akpKey(key cosekey.Key) []byte {
	// {1: 7, 3: alg, -1: pub}; alg is -49 or -50, pub over 255 octets.
	out := []byte{0xa3, 0x01, byte(cosekey.KtyAKP), 0x03, 0x38, byte(-1 - key.Alg), 0x20, 0x59, byte(len(key.Pub) >> 8), byte(len(key.Pub))}
	return append(out, key.Pub...)
}
