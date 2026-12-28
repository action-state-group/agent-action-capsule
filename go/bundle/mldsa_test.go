package bundle

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/action-state-group/agent-action-capsule/go/envelope"
	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mldsaSigner struct {
	private *mldsa.PrivateKey
	key     cosekey.Key
}

func newMLDSASigner(t *testing.T, alg int64, seed byte) mldsaSigner {
	t.Helper()
	params := mldsa.MLDSA65()
	if alg == envelope.COSEAlgorithmMLDSA87 {
		params = mldsa.MLDSA87()
	}
	bytes := make([]byte, mldsa.PrivateKeySize)
	bytes[0] = seed
	private, err := mldsa.NewPrivateKey(params, bytes)
	require.NoError(t, err)
	return mldsaSigner{private, cosekey.Key{Kty: cosekey.KtyAKP, Alg: alg, Pub: private.PublicKey().Bytes()}}
}

// envelope is a Producer Envelope over capsuleID, naming the key by its
// kidHash thumbprint.
func (s mldsaSigner) envelope(t *testing.T, capsuleID string, kidHash crypto.Hash) []byte {
	t.Helper()
	payload, err := hex.DecodeString(capsuleID)
	require.NoError(t, err)
	mode, err := cbor.CanonicalEncOptions().EncMode()
	require.NoError(t, err)
	protected, err := mode.Marshal(map[int64]interface{}{1: s.key.Alg, 3: envelope.ContentType, 4: cosekey.Thumbprint(s.key, kidHash)})
	require.NoError(t, err)
	toBeSigned, err := mode.Marshal([]interface{}{"Signature1", protected, []byte{}, payload})
	require.NoError(t, err)
	signature, err := s.private.SignDeterministic(toBeSigned, nil)
	require.NoError(t, err)
	data, err := mode.Marshal(cbor.Tag{Number: 18, Content: []interface{}{protected, map[int64]interface{}{}, payload, signature}})
	require.NoError(t, err)
	return data
}

// record is a producer capsule signed by s, its key_id in the kidHash form.
func (s mldsaSigner) record(t *testing.T, actionID string, kidHash crypto.Hash) map[string]interface{} {
	t.Helper()
	record := producerCapsule(t, actionID, capsuleOptions{})
	record["signature"] = hex.EncodeToString(s.envelope(t, cid(record), kidHash))
	record["key_id"] = hex.EncodeToString(cosekey.Thumbprint(s.key, kidHash))
	return record
}

// sameKeyContainer is an outer Bundle carrying a composed/v1 block that joins
// the two records on same_key.
func sameKeyContainer(t *testing.T, a, b map[string]interface{}) (map[string]interface{}, map[string]interface{}) {
	t.Helper()
	member := func(id string, record map[string]interface{}) map[string]interface{} {
		body := map[string]interface{}{"root": cid(record), "records": []interface{}{record}}
		digest, err := BundleDigest(body)
		require.NoError(t, err)
		return map[string]interface{}{"id": id, "observer": id, "request_digest": cid(record), "outcome": "artifact", "digest": digest, "bundle": body}
	}
	observer := func(id string) map[string]interface{} {
		return map[string]interface{}{"id": id, "role": "party", "custody_domain": id}
	}
	block := map[string]interface{}{
		"observers": []interface{}{observer("a"), observer("b")},
		"members":   []interface{}{member("a", a), member("b", b)},
		"joins":     []interface{}{map[string]interface{}{"members": []interface{}{"a", "b"}, "basis": "same_key", "state": "agree"}},
		// Replaced below: the digest does not cover itself.
		"composed_digest": cid(a),
	}
	digest, err := ComposedDigest(block)
	require.NoError(t, err)
	block["composed_digest"] = digest
	container := map[string]interface{}{"bundle_version": "2", "bundle_kind": "evidence-bundle/v2", "root": cid(a), "records": []interface{}{a}, "extensions": map[string]interface{}{ComposedKind: block}}
	return container, block
}

func composedExtension(t *testing.T, result VerificationResult) ComposedResult {
	t.Helper()
	require.Len(t, result.Extensions, 1)
	require.NotNil(t, result.Extensions[0].Composed)
	return *result.Extensions[0].Composed
}

func TestComposedSameKeyMLDSA(t *testing.T) {
	signer := newMLDSASigner(t, envelope.COSEAlgorithmMLDSA87, 1)
	other := newMLDSASigner(t, envelope.COSEAlgorithmMLDSA87, 2)
	short := newMLDSASigner(t, envelope.COSEAlgorithmMLDSA65, 3)
	cases := map[string]struct {
		a, b   map[string]interface{}
		keys   []cosekey.Key
		result string
		source string
	}{
		"-49":                     {short.record(t, "a", crypto.SHA256), short.record(t, "b", crypto.SHA256), []cosekey.Key{short.key}, "agree", KeySourceRecordSignature},
		"-50 SHA-256 and SHA-384": {signer.record(t, "a", crypto.SHA256), signer.record(t, "b", crypto.SHA384), []cosekey.Key{signer.key}, "agree", KeySourceRecordSignature},
		"two verified keys":       {signer.record(t, "a", crypto.SHA256), other.record(t, "b", crypto.SHA256), []cosekey.Key{signer.key, other.key}, "unjoined", KeySourceRecordSignature},
		"no key":                  {signer.record(t, "a", crypto.SHA256), signer.record(t, "b", crypto.SHA384), nil, "", KeySourceNone},
		"wrong key":               {signer.record(t, "a", crypto.SHA256), signer.record(t, "b", crypto.SHA384), []cosekey.Key{other.key}, "", KeySourceNone},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			container, block := sameKeyContainer(t, tc.a, tc.b)
			opts := Options{CandidateKeys: tc.keys}
			strict := VerifyStrict(container, StrictOptions{Options: opts})
			require.Len(t, strict.Records, 1)
			signature := envelope.Authored
			if tc.source == KeySourceNone {
				// No candidate matches the kid: the signature could not be checked.
				signature = envelope.Unchecked
			}
			assert.Equal(t, signature, strict.Records[0].Signature)
			for path, composed := range map[string]ComposedResult{
				"direct": VerifyComposed(block, opts),
				"plain":  composedExtension(t, VerifyBundleWithOptions(container, opts)),
				"strict": composedExtension(t, strict.VerificationResult),
			} {
				require.Len(t, composed.Joins, 1, "%s: %v", path, composed.Findings)
				join := composed.Joins[0]
				assert.Equal(t, tc.result, join.Derived, path)
				require.Len(t, join.KeySources, 2, path)
				for _, source := range join.KeySources {
					assert.Equal(t, tc.source, source.Source, path)
				}
				if tc.result == "unjoined" {
					require.Len(t, join.Keys, 2, path)
					assert.Equal(t, tc.a["key_id"], join.Keys[0].Key, path)
				}
			}
		})
	}
}

func TestBuildAndStrictVerifyMLDSA(t *testing.T) {
	for name, tc := range map[string]struct {
		alg  int64
		hash crypto.Hash
	}{
		"-49":         {envelope.COSEAlgorithmMLDSA65, crypto.SHA256},
		"-50 SHA-384": {envelope.COSEAlgorithmMLDSA87, crypto.SHA384},
	} {
		t.Run(name, func(t *testing.T) {
			signer := newMLDSASigner(t, tc.alg, 1)
			wrong := newMLDSASigner(t, tc.alg, 2)
			keys := []cosekey.Key{signer.key}
			record := producerCapsule(t, "a", capsuleOptions{})
			data, err := canonical.JCS(record)
			require.NoError(t, err)
			records := newRecords()
			records.held[cid(record)] = StoredRecord{Capsule: data, ProducerEnvelope: signer.envelope(t, cid(record), tc.hash)}
			source := makeLog(t, ids(record), records, -1)
			keyID := hex.EncodeToString(cosekey.Thumbprint(signer.key, tc.hash))

			opts := BuildOptions{Root: cid(record), IntervalFrom: 1, CandidateKeys: keys}
			built, err := BuildEvidenceBundle(t.Context(), source, opts)
			require.NoError(t, err)
			// SAFETY: BuildEvidenceBundle carries records as an array of objects.
			carried := built["records"].([]interface{})[0].(map[string]interface{})
			assert.Equal(t, keyID, carried["key_id"])
			for _, refused := range [][]cosekey.Key{nil, {wrong.key}} {
				opts.CandidateKeys = refused
				_, err = BuildEvidenceBundle(t.Context(), source, opts)
				requireRefusal(t, err, "producer envelope does not verify")
			}

			unproven, err := BuildUnprovenBundle([]map[string]interface{}{carried}, cid(record), UnprovenOptions{CandidateKeys: keys})
			require.NoError(t, err)
			// With no matching candidate the record's signature could not be
			// checked: it is carried, and strict verification never counts it
			// as a pass (INCOMPLETE), as for a runtime that cannot check it.
			for _, unresolved := range [][]cosekey.Key{nil, {wrong.key}} {
				carriedUnchecked, err := BuildUnprovenBundle([]map[string]interface{}{carried}, cid(record), UnprovenOptions{CandidateKeys: unresolved})
				require.NoError(t, err)
				assert.Equal(t, envelope.Unchecked, VerifyStrict(carriedUnchecked, StrictOptions{Options: Options{CandidateKeys: unresolved}}).Records[0].Signature)
			}

			for _, value := range []map[string]interface{}{built, unproven} {
				verified := VerifyStrict(value, StrictOptions{Options: Options{CandidateKeys: keys}})
				require.Len(t, verified.Records, 1)
				assert.Equal(t, envelope.Authored, verified.Records[0].Signature)
				// No candidate key and none carried: unresolved, a check that
				// could not run. The block is taken off on purpose.
				dropRecordKeys(value)
				without := VerifyStrict(value, StrictOptions{})
				assert.Equal(t, envelope.Unchecked, without.Records[0].Signature)
				assert.Equal(t, VerdictIncomplete, without.Verdict)
				assert.Equal(t, NamedClaim{Name: "signatures", ClaimResult: ClaimResult{Status: "withheld",
					Findings: []string{"producer_signature_unchecked:" + verified.Records[0].CapsuleID}}}, without.Claims[1])
				required := VerifyStrict(value, StrictOptions{RequireSignature: true})
				assert.Equal(t, "fail", required.Claims[1].Status)
				assert.Equal(t, VerdictInvalid, required.Verdict)
			}
		})
	}
}

// On a join that is not keyed, one public key under two producer signatures
// makes an agreement redundant, however each key_id names it (bundle -04,
// composed/v1 Observers).
func TestComposedOneSignerIsRedundant(t *testing.T) {
	signer := newMLDSASigner(t, envelope.COSEAlgorithmMLDSA87, 1)
	other := newMLDSASigner(t, envelope.COSEAlgorithmMLDSA87, 2)
	ed25519Record := func(actionID string, upper bool) map[string]interface{} {
		record := producerCapsule(t, actionID, capsuleOptions{})
		record["signature"] = hex.EncodeToString(signedEnvelope(t, cid(record)))
		// SAFETY: ed25519.PrivateKey.Public returns an ed25519.PublicKey.
		keyID := hex.EncodeToString(producerKey.Public().(ed25519.PublicKey))
		if upper {
			keyID = strings.ToUpper(keyID)
		}
		record["key_id"] = keyID
		return record
	}
	// Signed over another record's Capsule ID, so it does not verify.
	forged := signer.record(t, "b", crypto.SHA384)
	forged["signature"] = hex.EncodeToString(signer.envelope(t, cid(signer.record(t, "c", crypto.SHA256)), crypto.SHA384))

	cases := map[string]struct {
		a, b            map[string]interface{}
		compare         []interface{}
		derived, result string
		reasons         []string
	}{
		"ML-DSA-87 SHA-256 and SHA-384": {signer.record(t, "a", crypto.SHA256), signer.record(t, "b", crypto.SHA384), nil, "agree", "redundant", []string{"same_key"}},
		"Ed25519 in two hex cases":      {ed25519Record("a", false), ed25519Record("b", true), nil, "agree", "redundant", []string{"same_key"}},
		"equal key_id":                  {ed25519Record("a", false), ed25519Record("b", false), nil, "agree", "redundant", []string{"same_key_id"}},
		"two keys":                      {signer.record(t, "a", crypto.SHA256), other.record(t, "b", crypto.SHA384), nil, "agree", "corroborating", nil},
		"signature does not verify":     {signer.record(t, "a", crypto.SHA256), forged, nil, "agree", "corroborating", nil},
		"mismatch":                      {signer.record(t, "a", crypto.SHA256), signer.record(t, "b", crypto.SHA384), []interface{}{"/action_id"}, "mismatch", "not_applicable", nil},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, block := sameKeyContainer(t, tc.a, tc.b)
			sum := sha256.Sum256([]byte("ACME-CO"))
			join := map[string]interface{}{"members": []interface{}{"a", "b"}, "basis": "pre_agreed_identifier", "state": tc.derived, "pointer": "/operator", "identifier_digest": hex.EncodeToString(sum[:])}
			if tc.compare != nil {
				join["compare"] = tc.compare
			}
			block["joins"] = []interface{}{join}
			reseal(t, block)

			composed := VerifyComposed(block, Options{CandidateKeys: []cosekey.Key{signer.key, other.key}})
			require.Len(t, composed.Joins, 1, "%v", composed.Findings)
			assert.Equal(t, tc.derived, composed.Joins[0].Derived)
			require.Len(t, composed.Corroboration, 1)
			assert.Equal(t, tc.result, composed.Corroboration[0].Result)
			assert.Equal(t, tc.reasons, composed.Corroboration[0].Reasons)
		})
	}
}

// A page takes the caller's candidate keys: they decide a composed/v1 join
// (the plain run) and whether a producer selection is refused (the strict one).
func TestVerifyBundleForPageWithCandidateKeys(t *testing.T) {
	for name, tc := range map[string]struct {
		alg  int64
		hash crypto.Hash
	}{
		"-49":         {envelope.COSEAlgorithmMLDSA65, crypto.SHA256},
		"-50 SHA-384": {envelope.COSEAlgorithmMLDSA87, crypto.SHA384},
	} {
		t.Run(name, func(t *testing.T) {
			signer := newMLDSASigner(t, tc.alg, 1)
			keyed := Options{CandidateKeys: []cosekey.Key{signer.key}}

			container, _ := sameKeyContainer(t, signer.record(t, "a", tc.hash), signer.record(t, "b", tc.hash))
			join := composedExtension(t, VerifyBundleForPageWithOptions(container, keyed)).Joins
			require.Len(t, join, 1)
			assert.Equal(t, "agree", join[0].Derived)
			join = composedExtension(t, VerifyBundleForPage(container)).Joins
			require.Len(t, join, 1)
			assert.Equal(t, "not_derivable", join[0].Result)

			record := producerCapsule(t, "a", capsuleOptions{})
			data, err := canonical.JCS(record)
			require.NoError(t, err)
			records := newRecords()
			records.held[cid(record)] = StoredRecord{Capsule: data, ProducerEnvelope: signer.envelope(t, cid(record), tc.hash)}
			built, err := BuildEvidenceBundle(t.Context(), makeLog(t, ids(record), records, -1),
				BuildOptions{Root: cid(record), NoRange: true, CandidateKeys: keyed.CandidateKeys})
			require.NoError(t, err)
			// SAFETY: BuildEvidenceBundle carries records as an array of objects.
			carried := built["records"].([]interface{})[0].(map[string]interface{})
			// Only the caller's keys are under test here.
			dropRecordKeys(built)

			check := func(signature string, opts Options, verdict string, page bool) {
				t.Helper()
				strict := VerifyStrict(built, StrictOptions{Options: opts})
				require.Len(t, strict.Records, 1)
				assert.Equal(t, signature, strict.Records[0].Signature)
				assert.Equal(t, verdict, strict.Verdict)
				result := VerifyBundleForPageWithOptions(built, opts)
				assert.True(t, producerSelection(result) || !page)
				assert.Equal(t, page, Verified(result))
				if !page {
					// The signature refuses it; its proof holds (#917).
					assert.Equal(t, []string{"signatures"}, result.StrictFailures)
					assert.False(t, Drawable(result))
					assert.Equal(t, "pass", result.PerRecordMembership.Status)
				}
			}
			check(envelope.Authored, keyed, VerdictIncomplete, true)
			check(envelope.Unchecked, Options{}, VerdictIncomplete, true)

			// SAFETY: the producer carried the record's envelope as a hex string in signature.
			altered := []byte(carried["signature"].(string))
			if altered[len(altered)-1] == '0' {
				altered[len(altered)-1] = '1'
			} else {
				altered[len(altered)-1] = '0'
			}
			carried["signature"] = string(altered)
			check(envelope.Invalid, keyed, VerdictInvalid, false)
			check(envelope.Unchecked, Options{}, VerdictIncomplete, true)
		})
	}
}

// A page reads its checkpoint under the caller's checkpoint keys, in both runs.
func TestVerifyBundleForPageWithCheckpointKeys(t *testing.T) {
	raw, err := os.ReadFile(fixturePath)
	require.NoError(t, err)
	var fixtures []keyFixture
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	require.NoError(t, decoder.Decode(&fixtures))
	require.NotEmpty(t, fixtures)
	empty := Options{CheckpointKeys: []checkpoint.TrustedSigner{}}
	for _, f := range fixtures {
		alg := map[string]int64{"ML-DSA-65": checkpoint.AlgMLDSA65, "ML-DSA-87": checkpoint.AlgMLDSA87}[f.Name]
		public, err := hex.DecodeString(f.PublicKey)
		require.NoError(t, err)
		trusted, err := checkpoint.NewTrustedSigner(f.LogID, checkpoint.TrustedKey{Kty: checkpoint.KeyTypeAKP, Alg: alg, Pub: public}, checkpoint.ProfileDefault)
		require.NoError(t, err)
		assert.True(t, Verified(VerifyBundleForPageWithOptions(f.Bundle, Options{CheckpointKeys: []checkpoint.TrustedSigner{trusted}})), f.Name)
		uncovered := VerifyBundleForPageWithOptions(f.Bundle, empty)
		assert.False(t, Verified(uncovered), f.Name)
		assert.True(t, Drawable(uncovered), f.Name)
		assert.Equal(t, ClaimResult{Status: "withheld", Findings: []string{"checkpoint_unverified"}}, uncovered.PerRecordMembership, f.Name)
	}

	// A producer selection is read through the strict run, under the same keys.
	source, caps, _ := testChain(t)
	built, err := BuildEvidenceBundle(t.Context(), source, BuildOptions{Root: cid(caps[1]), NoRange: true, ClosureDepth: depth(0)})
	require.NoError(t, err)
	accepted := VerifyBundleForPageWithOptions(built, Options{})
	assert.True(t, producerSelection(accepted))
	assert.True(t, Verified(accepted))
	uncovered := VerifyBundleForPageWithOptions(built, empty)
	assert.True(t, producerSelection(uncovered))
	assert.False(t, Verified(uncovered))
	assert.True(t, Drawable(uncovered))
	assert.Equal(t, []string{"checkpoint_unverified"}, uncovered.PerRecordMembership.Findings)
}

// A page verification calls the caller's verification callbacks as often as
// the plain run does, though it runs the strict checks too.
func TestVerifyBundleForPageCallsCallbacksOnce(t *testing.T) {
	var calls int
	state := func(map[string]interface{}) string { calls++; return RefusalSignatureVerified }
	opts := Options{RefusalSignature: state, ResponseSignature: state}
	var total int
	for name, c := range composedCases(t) {
		container, _ := cloneCase(t, c)
		calls = 0
		VerifyBundleWithOptions(container, opts)
		plain := calls
		calls = 0
		VerifyBundleForPageWithOptions(container, opts)
		assert.Equal(t, plain, calls, name)
		total += plain
	}
	require.NotZero(t, total, "no composed vector calls a callback")
}

// dropRecordKeys takes a built Bundle's record-keys/v1 block off.
func dropRecordKeys(value map[string]interface{}) {
	if extensions, ok := value["extensions"].(map[string]interface{}); ok {
		delete(extensions, RecordKeysKind)
		if len(extensions) == 0 {
			delete(value, "extensions")
		}
	}
}
