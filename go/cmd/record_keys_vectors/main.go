// SPDX-License-Identifier: BSD-3-Clause

// Command record_keys_vectors writes vectors/bundle/record-keys/: the cases of
// the Evidence Bundle record-keys/v1 extension. It imports no implementation
// from this repository; CBOR, JCS, thumbprints and the COSE structures are
// written here from their specifications, and every expected result by hand
// from the draft. ML-DSA signatures use the deterministic variant.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	kind        = "record-keys/v1"
	draft       = "draft-mih-zhang-agent-disclosure-bundle-05"
	labelPrefix = "aac-record-keys-vectors/"
	contentType = "application/agent-action-capsule-id"
	ktyAKP      = 7
	algMLDSA44  = -48
	algMLDSA65  = -49
	algMLDSA87  = -50

	verified   = "verified"
	notChecked = "not checked"
	failed     = "does not verify"
)

func main() {
	out := filepath.Join("..", "vectors", "bundle", "record-keys")
	if len(os.Args) > 1 {
		out = os.Args[1]
	}
	base, err := os.ReadFile(filepath.Join("..", "vectors", "bundle", "report-single-record.json"))
	if err != nil {
		fail(err)
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		fail(err)
	}
	for name, data := range Generate(base) {
		if err := os.WriteFile(filepath.Join(out, name), data, 0o644); err != nil {
			fail(err)
		}
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

// ---- keys and envelopes ---------------------------------------------------

type signer struct {
	alg int
	key *mldsa.PrivateKey
}

func mldsaSigner(alg int, label string) signer {
	params := map[int]mldsa.Parameters{algMLDSA44: mldsa.MLDSA44(), algMLDSA65: mldsa.MLDSA65(), algMLDSA87: mldsa.MLDSA87()}[alg]
	seed := sha256.Sum256([]byte(labelPrefix + label))
	key, err := mldsa.NewPrivateKey(params, seed[:])
	if err != nil {
		panic(err)
	}
	return signer{alg: alg, key: key}
}

// coseKey is the public AKP COSE_Key {1: 7, 3: alg, -1: pub}, deterministically
// encoded, with any extra members appended as key/value pairs.
func coseKey(alg int, pub []byte, extra ...[]byte) []byte {
	entries := append([][]byte{cborInt(1), cborInt(ktyAKP), cborInt(3), cborInt(alg), cborInt(-1), cborBytes(pub)}, extra...)
	return cborMap(entries...)
}

func (s signer) cose() []byte { return coseKey(s.alg, s.key.PublicKey().Bytes()) }

func (s signer) hexKey() string { return hex.EncodeToString(s.cose()) }

func thumbprint(coseKey []byte, long bool) []byte {
	if long {
		sum := sha512.Sum384(coseKey)
		return sum[:]
	}
	sum := sha256.Sum256(coseKey)
	return sum[:]
}

func cborBytes(b []byte) []byte { return append(head(0x40, uint64(len(b))), b...) }
func cborText(s string) []byte  { return append(head(0x60, uint64(len(s))), s...) }

func cborArray(items ...[]byte) []byte {
	return append(head(0x80, uint64(len(items))), bytes.Join(items, nil)...)
}

// sign is the record's Producer Envelope: a tagged COSE_Sign1 over the raw
// Capsule ID, whose kid and the record's key_id are the thumbprint.
func (s signer) sign(capsuleID, kid []byte, tamper bool) string {
	protected := cborMap(cborInt(1), cborInt(s.alg), cborInt(3), cborText(contentType), cborInt(4), cborBytes(kid))
	signature, err := s.key.SignDeterministic(cborArray(cborText("Signature1"), cborBytes(protected), cborBytes(nil), cborBytes(capsuleID)), nil)
	if err != nil {
		panic(err)
	}
	if tamper {
		signature[0] ^= 1
	}
	envelope := cborArray(cborBytes(protected), cborMap(), cborBytes(capsuleID), cborBytes(signature))
	return hex.EncodeToString(append([]byte{0xd2}, envelope...))
}

// ---- Bundles --------------------------------------------------------------

type object = map[string]interface{}

func decode(data []byte) object {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var v object
	if err := d.Decode(&v); err != nil {
		panic(err)
	}
	return integers(v).(object)
}

// integers turns the decoder's numbers into the int the JCS writer takes.
func integers(v interface{}) interface{} {
	switch v := v.(type) {
	case object:
		for k, item := range v {
			v[k] = integers(item)
		}
	case []interface{}:
		for i, item := range v {
			v[i] = integers(item)
		}
	case json.Number:
		n, err := v.Int64()
		if err != nil || n > math.MaxInt32 {
			panic("unsupported number " + v.String())
		}
		return int(n)
	}
	return v
}

// signedBundle is the base report Bundle whose first record carries s's
// envelope and key_id.
func signedBundle(base []byte, s signer, long, tamper bool) (object, string) {
	return signedWith(base, s, long, long, tamper)
}

// signedWith is signedBundle with the hash of the envelope's kid and of the
// record's key_id chosen apart.
func signedWith(base []byte, s signer, longKid, longKeyID, tamper bool) (object, string) {
	for _, c := range decode(base)["cases"].([]interface{}) {
		c := c.(object)
		if c["name"] != "pos-single-record-report" {
			continue
		}
		bundle := c["bundle"].(object)
		record := bundle["records"].([]interface{})[0].(object)
		id := record["capsule_id"].(string)
		raw, err := hex.DecodeString(id)
		if err != nil {
			panic(err)
		}
		record["signature"] = s.sign(raw, thumbprint(s.cose(), longKid), tamper)
		record["key_id"] = hex.EncodeToString(thumbprint(s.cose(), longKeyID))
		return bundle, id
	}
	panic("base case not found")
}

func withBlock(bundle object, block interface{}) object {
	out := object{"extensions": object{kind: block}}
	for k, v := range bundle {
		out[k] = v
	}
	return out
}

func keys(entries ...string) object {
	list := make([]interface{}, len(entries))
	for i, e := range entries {
		list[i] = e
	}
	return object{"cose_keys": list}
}

func digest(bundle object) string {
	body := object{}
	for k, v := range bundle {
		if k != "countersignatures" {
			body[k] = v
		}
	}
	sum := sha256.Sum256(jcs(body))
	return hex.EncodeToString(sum[:])
}

// countersigned adds one countersign/v1 entry over the digest of over.
func countersigned(bundle, over object) object {
	seed := sha256.Sum256([]byte(labelPrefix + "countersigner"))
	private := ed25519.NewKeyFromSeed(seed[:])
	signer := object{"id": "did:web:countersign.example", "key_id": hex.EncodeToString(private.Public().(ed25519.PublicKey))}
	statement := object{"checks": []interface{}{object{"name": "chain consistency", "result": "established"}},
		"recomputed_at": "2026-12-24T00:00:00Z", "scope": object{"ledger_id": "ledger:test", "closure_depth": 0}}
	entry := object{"type": "countersign/v1", "signer": signer, "over": digest(over), "statement": statement}
	entry["signature"] = hex.EncodeToString(ed25519.Sign(private, jcs(entry)))
	out := object{"countersignatures": []interface{}{entry}}
	for k, v := range bundle {
		out[k] = v
	}
	return out
}

// ---- cases ----------------------------------------------------------------

type ignored struct {
	Index  int    `json:"index"`
	Reason string `json:"reason"`
}

type recordExpected struct {
	ProducerSignature string `json:"producer_signature"`
	KeySource         string `json:"key_source,omitempty"`
}

type expected struct {
	ProducerSignature string    `json:"producer_signature,omitempty"`
	KeySource         string    `json:"key_source,omitempty"`
	MalformedBlock    bool      `json:"malformed_block"`
	Ignored           []ignored `json:"ignored"`
	Stamp             string    `json:"stamp,omitempty"`
	// Records is stated, in place of the two members above it, for a Bundle
	// of several records: one entry per record, in order.
	Records []recordExpected `json:"records,omitempty"`
	// LeftOutKids is what a producer building this Bundle reports: the kid of
	// each key left out of the block.
	LeftOutKids []string `json:"left_out_kids,omitempty"`
}

type vector struct {
	ID           string   `json:"id"`
	Description  string   `json:"description"`
	CapsuleID    string   `json:"capsule_id"`
	Bundle       object   `json:"bundle"`
	BundleDigest string   `json:"bundle_digest"`
	CallerKeys   []string `json:"caller_keys"`
	Expect       expected `json:"expect"`
	// WithoutKind is what a verifier that does not implement the kind reports.
	WithoutKind string `json:"producer_signature_without_kind"`
}

func cases(base []byte) []vector {
	own := mldsaSigner(algMLDSA65, "producer")
	other := mldsaSigner(algMLDSA65, "other")
	large := mldsaSigner(algMLDSA87, "producer-87")
	small := mldsaSigner(algMLDSA44, "producer-44")
	plain, id := signedBundle(base, own, false, false)

	var out []vector
	add := func(name, description string, bundle object, callerKeys []string, e expected) {
		if e.Ignored == nil {
			e.Ignored = []ignored{}
		}
		if callerKeys == nil {
			callerKeys = []string{}
		}
		without := notChecked
		if len(callerKeys) > 0 && e.Records == nil {
			without = e.ProducerSignature
		}
		out = append(out, vector{ID: name, Description: description, CapsuleID: id, Bundle: bundle,
			BundleDigest: digest(bundle), CallerKeys: callerKeys, Expect: e, WithoutKind: without})
	}
	fromBundle := expected{ProducerSignature: verified, KeySource: "bundle"}
	unresolved := func(ig ...ignored) expected { return expected{ProducerSignature: notChecked, Ignored: ig} }
	malformedBlock := expected{ProducerSignature: notChecked, MalformedBlock: true}

	add("carried-key", "the block carries the key the record's signature names", withBlock(plain, keys(own.hexKey())), nil, fromBundle)
	add("no-block", "no key is supplied by the caller or the Bundle", plain, nil, unresolved())
	add("wrong-key-for-the-key-id", "the block carries only another key; it selects nothing", withBlock(plain, keys(other.hexKey())), nil,
		unresolved(ignored{0, "unnamed"}))
	add("unnamed-key-beside-the-named-one", "a key no record names is ignored and reported", withBlock(plain, keys(other.hexKey(), own.hexKey())), nil,
		expected{ProducerSignature: verified, KeySource: "bundle", Ignored: []ignored{{0, "unnamed"}}})
	add("two-entries-for-one-key-id", "the second entry of one key is a duplicate", withBlock(plain, keys(own.hexKey(), own.hexKey())), nil,
		expected{ProducerSignature: verified, KeySource: "bundle", Ignored: []ignored{{1, "duplicate"}}})
	add("caller-and-bundle", "a key both supply is reported as the caller's", withBlock(plain, keys(own.hexKey())), []string{own.hexKey()},
		expected{ProducerSignature: verified, KeySource: "caller"})
	add("wrong-caller-key", "the caller's key is not the one kid names; the carried key is used and reported as the Bundle's",
		withBlock(plain, keys(own.hexKey())), []string{other.hexKey()}, fromBundle)
	// Without the block that key checks nothing.
	out[len(out)-1].WithoutKind = notChecked

	bad, _ := signedBundle(base, own, false, true)
	add("tampered-signature", "a signature that does not verify under the carried key does not verify, as under a caller's key",
		withBlock(bad, keys(own.hexKey())), nil, expected{ProducerSignature: failed})

	long, _ := signedBundle(base, large, true, false)
	add("sha384-kid", "a 48-octet kid selects the SHA-384 thumbprint of the carried ML-DSA-87 key",
		withBlock(long, keys(large.hexKey())), nil, fromBundle)

	for _, m := range []struct {
		name, description  string
		longKid, longKeyID bool
	}{
		{"sha256-kid-mldsa87", "an ML-DSA-87 record may name its key by SHA-256: the hash follows kid, not the algorithm", false, false},
		{"sha384-kid-sha256-key-id", "the hash of a carried key's thumbprint follows kid, not key_id", true, false},
		{"sha256-kid-sha384-key-id", "the hash of a carried key's thumbprint follows kid, not key_id", false, true},
	} {
		mixed, _ := signedWith(base, large, m.longKid, m.longKeyID, false)
		add(m.name, m.description, withBlock(mixed, keys(large.hexKey())), nil, fromBundle)
	}

	mismatch, _ := signedBundle(base, own, false, false)
	mismatch["records"].([]interface{})[0].(object)["key_id"] = hex.EncodeToString(thumbprint(other.cose(), false))
	add("key-id-is-not-kid", "a key_id of kid's length and another value does not verify, with or without a key",
		withBlock(mismatch, keys(own.hexKey())), nil, expected{ProducerSignature: failed})
	out[len(out)-1].WithoutKind = failed

	// The envelope says ML-DSA-65; its kid is the thumbprint of an ML-DSA-87 key.
	crossed, _ := signedBundle(base, own, false, false)
	record := crossed["records"].([]interface{})[0].(object)
	raw, err := hex.DecodeString(id)
	if err != nil {
		panic(err)
	}
	kid := thumbprint(large.cose(), false)
	record["signature"] = own.sign(raw, kid, false)
	record["key_id"] = hex.EncodeToString(kid)
	add("kid-selects-a-key-of-another-alg", "a carried key whose alg is not the envelope's is no candidate; the record is not failed",
		withBlock(crossed, keys(large.hexKey())), nil, unresolved(ignored{0, "unnamed"}))

	add("two-entries-for-an-unnamed-key", "the second is a duplicate, the first unnamed", withBlock(plain, keys(other.hexKey(), other.hexKey())), nil,
		unresolved(ignored{0, "unnamed"}, ignored{1, "duplicate"}))

	pub := own.key.PublicKey().Bytes()
	for _, m := range []struct{ name, description, entry string }{
		{"uppercase-hex", "the entry is not lowercase hex", strings.ToUpper(own.hexKey())},
		{"short-pub", "pub is one octet short of ML-DSA-65's length", hex.EncodeToString(coseKey(algMLDSA65, pub[1:]))},
		{"alg-ml-dsa-44", "alg -48 is not accepted", small.hexKey()},
		{"wrong-alg-for-pub", "alg -50 with an ML-DSA-65 pub", hex.EncodeToString(coseKey(algMLDSA87, pub))},
		{"private-parameter", "the COSE_Key holds a private-key parameter (-2)", hex.EncodeToString(coseKey(algMLDSA65, pub, cborInt(-2), cborBytes(make([]byte, 32))))},
		{"not-a-cose-key", "the entry is not a COSE_Key", "00"},
		{"long-pub", "pub is one octet longer than ML-DSA-65's length", hex.EncodeToString(coseKey(algMLDSA65, append(append([]byte{}, pub...), 0)))},
		{"not-akp", "an Ed25519 (OKP) key", hex.EncodeToString(cborMap(cborInt(1), cborInt(1), cborInt(-1), cborInt(6), cborInt(-2), cborBytes(make([]byte, 32))))},
		{"extra-parameter", "the COSE_Key holds a kid (2) beside the three parameters", hex.EncodeToString(coseKey(algMLDSA65, pub, cborInt(2), cborBytes([]byte{1})))},
	} {
		add("malformed-entry-"+m.name, m.description, withBlock(plain, keys(m.entry)), nil, unresolved(ignored{0, "malformed"}))
	}

	add("malformed-entry-beside-a-good-one", "one bad entry does not cost the block its other keys",
		withBlock(plain, keys("00", own.hexKey())), nil,
		expected{ProducerSignature: verified, KeySource: "bundle", Ignored: []ignored{{0, "malformed"}}})
	// The same key with alg written before kty: not the core deterministic order.
	reordered := append(head(0xa0, 3), bytes.Join([][]byte{cborInt(3), cborInt(algMLDSA65), cborInt(1), cborInt(ktyAKP), cborInt(-1), cborBytes(pub)}, nil)...)
	add("malformed-entry-not-deterministic", "the right key in another CBOR member order",
		withBlock(plain, keys(hex.EncodeToString(reordered))), nil, unresolved(ignored{0, "malformed"}))
	full := make([]string, 16)
	repeats := make([]ignored, 0, 15)
	for i := range full {
		full[i] = own.hexKey()
		if i > 0 {
			repeats = append(repeats, ignored{i, "duplicate"})
		}
	}
	add("block-at-the-size-limit", "16 entries are read", withBlock(plain, keys(full...)), nil,
		expected{ProducerSignature: verified, KeySource: "bundle", Ignored: repeats})

	many := make([]string, 17)
	for i := range many {
		many[i] = own.hexKey()
	}
	add("block-over-the-size-limit", "17 entries: the whole block is malformed", withBlock(plain, keys(many...)), nil, malformedBlock)
	add("empty-block", "cose_keys is empty", withBlock(plain, keys()), nil, malformedBlock)
	add("block-not-an-object", "the value is the bare key", withBlock(plain, own.hexKey()), nil, malformedBlock)

	with := withBlock(plain, keys(own.hexKey()))
	stamped := func(name, description string, bundle object, e expected, stamp string) {
		e.Stamp = stamp
		add(name, description, bundle, nil, e)
	}
	stamped("countersigned-without-block", "a countersignature by another key over a Bundle with no block",
		countersigned(plain, plain), unresolved(), "unresolved signer")
	stamped("countersigned-with-block", "the block built before the countersignature changes nothing about the signer",
		countersigned(with, with), fromBundle, "unresolved signer")
	stamped("block-added-after-countersigning", "adding the block changes the bundle digest, so the earlier countersignature is invalid",
		countersigned(with, plain), fromBundle, "invalid")

	seed := sha256.Sum256([]byte(labelPrefix + "countersigner"))
	countersigner := hex.EncodeToString(ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey))
	declared := withBlock(plain, keys(own.hexKey()))
	declared["extensions"].(object)["producer-key/v1"] = object{"public_key": countersigner}
	stamped("declared-producer-countersigns", "producer-key/v1 still decides independence beside the block",
		countersigned(declared, declared), fromBundle, "not independent")
	seventeen, first, carried, leftOut := manyKeys(base)
	perRecord := make([]recordExpected, 17)
	for i := range perRecord {
		perRecord[i] = recordExpected{ProducerSignature: verified, KeySource: "bundle"}
	}
	perRecord[16] = recordExpected{ProducerSignature: notChecked}
	id = first
	add("seventeen-named-keys", "17 records name 17 keys: the block carries the first 16 in record order, and the 17th record is not checked",
		withBlock(seventeen, keys(carried...)), nil, expected{Records: perRecord, LeftOutKids: leftOut})
	return out
}

// manyKeys is the base Bundle with 17 records, each its own Capsule signed by
// its own key, with the first record's Capsule ID and the first 16 keys.
func manyKeys(base []byte) (object, string, []string, []string) {
	bundle, _ := signedBundle(base, mldsaSigner(algMLDSA65, "many-00"), false, false)
	template := bundle["records"].([]interface{})[0].(object)
	var records []interface{}
	var carried, leftOut []string
	var first string
	for i := 0; i < 17; i++ {
		s := mldsaSigner(algMLDSA65, fmt.Sprintf("many-%02d", i))
		record := object{}
		for name, value := range template {
			if name != "signature" && name != "key_id" && name != "capsule_id" {
				record[name] = value
			}
		}
		record["action_id"] = fmt.Sprintf("record-keys-%02d", i)
		id, err := canonical.ComputeCapsuleID(record)
		if err != nil {
			panic(err)
		}
		raw, err := hex.DecodeString(id)
		if err != nil {
			panic(err)
		}
		record["capsule_id"] = id
		record["signature"] = s.sign(raw, thumbprint(s.cose(), false), false)
		record["key_id"] = hex.EncodeToString(thumbprint(s.cose(), false))
		records = append(records, record)
		if i == 0 {
			first = id
		}
		if i < 16 {
			carried = append(carried, s.hexKey())
		} else {
			leftOut = append(leftOut, hex.EncodeToString(thumbprint(s.cose(), false)))
		}
	}
	out := object{}
	for name, value := range bundle {
		out[name] = value
	}
	out["records"], out["root"] = records, first
	return out, first, carried, leftOut
}

// Generate returns every file of vectors/bundle/record-keys/ by name, from the
// bytes of vectors/bundle/report-single-record.json.
func Generate(base []byte) map[string][]byte {
	built := cases(base)
	files := map[string][]byte{
		"README.md": []byte(readme),
		"vectors.json": dumpJSON(object{
			"format_version": "1", "spec": draft, "extension_kind": kind,
			"provenance": "spec-derived", "count": len(built), "cases": built,
		}),
	}
	names := []string{"README.md", "vectors.json"}
	var sums strings.Builder
	for _, name := range names {
		fmt.Fprintf(&sums, "%x  %s\n", sha256.Sum256(files[name]), name)
	}
	files["SHA256SUMS"] = []byte(sums.String())
	return files
}

func head(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{major | byte(n)}
	case n <= 0xff:
		return []byte{major | 24, byte(n)}
	case n <= 0xffff:
		return []byte{major | 25, byte(n >> 8), byte(n)}
	}
	return []byte{major | 26, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
}

func cborInt(v int) []byte {
	if v < 0 {
		return head(0x20, uint64(-1-v))
	}
	return head(0x00, uint64(v))
}

// cborMap writes key/value pairs in bytewise order of the encoded keys, the
// core deterministic order of RFC 8949 section 4.2.1.
func cborMap(entries ...[]byte) []byte {
	type pair struct{ key, value []byte }
	pairs := make([]pair, 0, len(entries)/2)
	for i := 0; i < len(entries); i += 2 {
		pairs = append(pairs, pair{entries[i], entries[i+1]})
	}
	sort.Slice(pairs, func(i, j int) bool { return bytes.Compare(pairs[i].key, pairs[j].key) < 0 })
	out := head(0xa0, uint64(len(pairs)))
	for _, p := range pairs {
		out = append(append(out, p.key...), p.value...)
	}
	return out
}

// jcs serializes the JSON values this generator uses (objects, arrays,
// strings of printable ASCII without escapes beyond quote and backslash,
// booleans, small non-negative integers) per RFC 8785: members sorted, no
// whitespace.
func jcs(v interface{}) []byte {
	switch v := v.(type) {
	case map[string]interface{}:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var out []byte
		out = append(out, '{')
		for i, k := range keys {
			if i > 0 {
				out = append(out, ',')
			}
			out = append(append(append(out, jcs(k)...), ':'), jcs(v[k])...)
		}
		return append(out, '}')
	case string:
		var out []byte
		out = append(out, '"')
		for _, r := range v {
			if r < 0x20 || r > 0x7e {
				panic("jcs: only printable ASCII is supported here")
			}
			if r == '"' || r == '\\' {
				out = append(out, '\\')
			}
			out = append(out, byte(r))
		}
		return append(out, '"')
	case []interface{}:
		out := []byte{'['}
		for i, item := range v {
			if i > 0 {
				out = append(out, ',')
			}
			out = append(out, jcs(item)...)
		}
		return append(out, ']')
	case int:
		if v < 0 || int64(v) > 1<<53 {
			panic("jcs: only small non-negative integers are supported here")
		}
		return []byte(fmt.Sprint(v))
	case bool:
		if v {
			return []byte("true")
		}
		return []byte("false")
	}
	panic(fmt.Sprintf("jcs: unsupported %T", v))
}

func dumpJSON(v interface{}) []byte {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(v); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

const readme = `# Evidence Bundle record-keys/v1 vectors

These vectors cover the record-keys/v1 extension kind of
draft-mih-zhang-agent-disclosure-bundle-05, "The record-keys/v1 Extension".

Each case of vectors.json is a Bundle whose record, or records, carry an ML-DSA
Producer Envelope, the caller_keys a verifier is given (hex COSE_Key), and
what it reports in expect:

- producer_signature: "verified", "not checked" or "does not verify";
- key_source, when verified: "caller" or "bundle";
- malformed_block, and the ignored entries of the block by index, with the
  reason ("malformed", "duplicate" or "unnamed");
- stamp, when the Bundle carries a countersignature.

- records, in place of producer_signature and key_source, for a Bundle of
  several records: one entry per record, in order;
- left_out_kids, where records name more than 16 keys: the kid of each key a
  producer of this Bundle leaves out of the block and reports to its caller.

producer_signature_without_kind is what a verifier that does not implement
the kind reports for the same Bundle and caller keys, for each of its records.

Keys are TEST-ONLY: each seed is SHA-256 of "aac-record-keys-vectors/<label>".
ML-DSA signatures use the deterministic variant, so the directory regenerates
byte for byte:

    cd go && GOWORK=off go run ./cmd/record_keys_vectors
`
