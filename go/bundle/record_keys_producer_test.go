package bundle

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/action-state-group/agent-action-capsule/go/envelope"
)

type namedRecord struct {
	id     string
	record map[string]interface{}
	key    cosekey.Key
}

// newMLDSARecord is a capsule signed by its own ML-DSA-65 key.
func newMLDSARecord(t *testing.T, seed byte) namedRecord {
	t.Helper()
	signer := newMLDSASigner(t, envelope.COSEAlgorithmMLDSA65, seed)
	record := signer.record(t, fmt.Sprintf("action-%d", seed), crypto.SHA256)
	return namedRecord{cid(record), record, signer.key}
}

func TestProducerCarriesOnlyNamedKeys(t *testing.T) {
	named, other := newMLDSARecord(t, 1), newMLDSARecord(t, 2)
	keys := []cosekey.Key{other.key, named.key, named.key}
	built, err := BuildUnprovenBundle([]map[string]interface{}{named.record}, named.id, UnprovenOptions{CandidateKeys: keys})
	require.NoError(t, err)
	assert.Equal(t, map[string]interface{}{"cose_keys": []interface{}{hex.EncodeToString(akpKey(named.key))}},
		// SAFETY: BuildUnprovenBundle adds record keys under an extensions object.
		built["extensions"].(map[string]interface{})[RecordKeysKind])

	// The Bundle's own bytes now check the record.
	result := VerifyStrict(built, StrictOptions{})
	require.Len(t, result.Records, 1)
	assert.Equal(t, KeyFromBundle, result.Records[0].KeySource)
	assert.Empty(t, result.RecordKeys.Ignored)
}

func TestProducerAboveTheKeyLimit(t *testing.T) {
	var records []map[string]interface{}
	var keys []cosekey.Key
	var want []interface{}
	var root string
	for i := 0; i < maxRecordKeys+2; i++ {
		r := newMLDSARecord(t, byte(i+1))
		records, root = append(records, r.record), r.id
		// The caller's order is the reverse of the records'.
		keys = append([]cosekey.Key{r.key}, keys...)
		if i < maxRecordKeys {
			want = append(want, hex.EncodeToString(akpKey(r.key)))
		}
	}
	// A second record under the first key adds no second entry.
	again := newMLDSASigner(t, envelope.COSEAlgorithmMLDSA65, 1).record(t, "again", crypto.SHA256)
	records = append(records[:1], append([]map[string]interface{}{again}, records[1:]...)...)

	var left []string
	built, err := BuildUnprovenBundle(records, root, UnprovenOptions{CandidateKeys: keys, LeftOutRecordKeys: func(ids []string) { left = ids }})
	require.NoError(t, err)
	// SAFETY: the builder's record-keys block is an object under extensions.
	block := built["extensions"].(map[string]interface{})[RecordKeysKind].(map[string]interface{})
	assert.Equal(t, want, block["cose_keys"])
	// The helper names each key by the same thumbprint in kid and key_id.
	last := len(records) - 1
	// SAFETY: newMLDSARecord's records carry key_id as a string.
	assert.Equal(t, []string{records[last-1]["key_id"].(string), records[last]["key_id"].(string)}, left)

	result := VerifyStrict(built, StrictOptions{})
	assert.False(t, result.RecordKeys.MalformedBlock)
	assert.Equal(t, envelope.Unchecked, result.Records[last].Signature)
}

func TestProducerLogsTheKeysLeftOutWithoutACallback(t *testing.T) {
	var records []map[string]interface{}
	var keys []cosekey.Key
	var root string
	for i := 0; i < maxRecordKeys+1; i++ {
		r := newMLDSARecord(t, byte(i+1))
		records, keys, root = append(records, r.record), append(keys, r.key), r.id
	}
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	_, err := BuildUnprovenBundle(records, root, UnprovenOptions{CandidateKeys: keys})
	require.NoError(t, err)
	// SAFETY: newMLDSARecord's records carry key_id as a string.
	assert.Contains(t, logged.String(), records[maxRecordKeys]["key_id"].(string))
}

func TestProducerReportsNothingWhenItRefuses(t *testing.T) {
	var records []map[string]interface{}
	var keys []cosekey.Key
	var root string
	for i := 0; i < maxRecordKeys+1; i++ {
		r := newMLDSARecord(t, byte(i+1))
		records, keys, root = append(records, r.record), append(keys, r.key), r.id
	}
	// SAFETY: newMLDSARecord's records carry signature as a string.
	signature := []byte(records[maxRecordKeys]["signature"].(string))
	signature[len(signature)-1] ^= 1
	records[maxRecordKeys]["signature"] = string(signature)
	_, err := BuildUnprovenBundle(records, root, UnprovenOptions{CandidateKeys: keys, LeftOutRecordKeys: func([]string) { t.Fatal("reported") }})
	assert.Error(t, err)
}

func TestProducerRefusesACallersRecordKeys(t *testing.T) {
	_, err := checkOptions(nil, nil, nil, "", map[string]interface{}{RecordKeysKind: map[string]interface{}{}})
	assert.ErrorContains(t, err, RecordKeysKind)
}
