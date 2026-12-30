// SPDX-License-Identifier: BSD-3-Clause

// Command pq_vectors writes vectors/pq-mldsa/, vectors/cnsa-sha384/ and
// vectors/evidence-request/signature-algorithms.json (evidence_request.go).
// vectors/pq-mldsa/ holds Producer Envelopes under
// ML-DSA-65 (-49) and ML-DSA-87 (-50), the CNSA 2.0 profile's SHA-384
// thumbprint kid, their negatives, record-level verdicts, and a re-anchor chain from an Ed25519
// receipt to an ML-DSA one (draft-mih-scitt-agent-action-capsule-07,
// Signature algorithms and Cross-algorithm re-anchoring).
//
// It imports no implementation from this module: CBOR, JCS, COSE Key
// Thumbprints (RFC 9679), RFC 9162 trees and the COSE structures are written
// here from their specifications, and the expected results by hand from the
// draft. Keys are derived from public labels and signatures are
// deterministic (ML-DSA SignDeterministic, Ed25519), so the directory
// regenerates byte for byte. The keys are test material only.
//
// Run from go/: GOWORK=off go run ./cmd/pq_vectors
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
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	algEdDSA   = -8
	algMLDSA44 = -48
	algMLDSA65 = -49
	algMLDSA87 = -50
	ktyOKP     = 1
	ktyAKP     = 7
	crvEd25519 = 6

	contentType = "application/agent-action-capsule-id"
	labelPrefix = "aac-pq-vectors/"
	profile     = "draft-mih-scitt-agent-action-capsule-07"
)

func main() {
	root := filepath.Join("..", "vectors")
	if len(os.Args) > 1 {
		root = os.Args[1]
	}
	write(filepath.Join(root, "pq-mldsa"), Generate())
	write(filepath.Join(root, "cnsa-sha384"), GenerateCNSA())
	write(filepath.Join(root, "evidence-request"), map[string][]byte{evidenceRequestFile: EvidenceRequestCorpus()})
}

func write(out string, files map[string][]byte) {
	for _, name := range sortedNames(files) {
		path := filepath.Join(out, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			fail(err)
		}
		if err := os.WriteFile(path, files[name], 0o644); err != nil {
			fail(err)
		}
	}
	fmt.Printf("wrote %d files to %s\n", len(files), out)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

// Generate returns every file of vectors/pq-mldsa/ by its slash path.
func Generate() map[string][]byte {
	files := map[string][]byte{
		"README.md":             []byte(readme),
		"envelope/vectors.json": envelopeCorpus(),
		"reanchor/vectors.json": reanchorCorpus(),
		"record/vectors.json":   recordCorpus(),
		"same-key/vectors.json": sameKeyCorpus(),
	}
	files["manifest.json"] = dumpJSON(map[string]interface{}{
		"set":     "pq-mldsa",
		"profile": profile,
		"corpora": map[string]string{
			"envelope": "envelope/vectors.json",
			"reanchor": "reanchor/vectors.json",
			"record":   "record/vectors.json",
			"same-key": "same-key/vectors.json",
		},
		"generator": "go/cmd/pq_vectors",
	})
	files["SHA256SUMS"] = sums(files)
	return files
}

// sums is the SHA256SUMS file over files.
func sums(files map[string][]byte) []byte {
	var out strings.Builder
	for _, name := range sortedNames(files) {
		sum := sha256.Sum256(files[name])
		fmt.Fprintf(&out, "%x  %s\n", sum, name)
	}
	return []byte(out.String())
}

func sortedNames(files map[string][]byte) []string {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// ---- keys -----------------------------------------------------------------

func seed(label string) []byte {
	sum := sha256.Sum256([]byte(labelPrefix + label))
	return sum[:]
}

type signer struct {
	alg   int
	mldsa *mldsa.PrivateKey
	ed    ed25519.PrivateKey
}

func mldsaSigner(alg int, label string) signer {
	params := map[int]mldsa.Parameters{algMLDSA44: mldsa.MLDSA44(), algMLDSA65: mldsa.MLDSA65(), algMLDSA87: mldsa.MLDSA87()}[alg]
	key, err := mldsa.NewPrivateKey(params, seed(label))
	if err != nil {
		panic(err)
	}
	return signer{alg: alg, mldsa: key}
}

func edSigner(label string) signer {
	return signer{alg: algEdDSA, ed: ed25519.NewKeyFromSeed(seed(label))}
}

func (s signer) pub() []byte {
	if s.mldsa != nil {
		return s.mldsa.PublicKey().Bytes()
	}
	return []byte(s.ed.Public().(ed25519.PublicKey))
}

func (s signer) sign(message []byte) []byte {
	if s.mldsa != nil {
		signature, err := s.mldsa.SignDeterministic(message, nil)
		if err != nil {
			panic(err)
		}
		return signature
	}
	return ed25519.Sign(s.ed, message)
}

// coseKey is the public COSE_Key, deterministically encoded: OKP
// {1: 1, -1: 6, -2: x}, AKP {1: 7, 3: alg, -1: pub}. keyAlg overrides the
// AKP alg, to build a key whose alg is not the signer's.
func (s signer) coseKey(keyAlg int) []byte {
	if s.mldsa == nil {
		return cborMap(cborInt(1), cborInt(ktyOKP), cborInt(-1), cborInt(crvEd25519), cborInt(-2), cborBytes(s.pub()))
	}
	return cborMap(cborInt(1), cborInt(ktyAKP), cborInt(3), cborInt(keyAlg), cborInt(-1), cborBytes(s.pub()))
}

func (s signer) key() []byte { return s.coseKey(s.alg) }

// thumbprint is the RFC 9679 COSE Key Thumbprint: the hash of the
// deterministically encoded required parameters, which coseKey already is.
func thumbprint(coseKey []byte, sha384 bool) []byte {
	if sha384 {
		sum := sha512.Sum384(coseKey)
		return sum[:]
	}
	sum := sha256.Sum256(coseKey)
	return sum[:]
}

// ---- CBOR -----------------------------------------------------------------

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

func cborBytes(b []byte) []byte { return append(head(0x40, uint64(len(b))), b...) }
func cborText(s string) []byte  { return append(head(0x60, uint64(len(s))), s...) }

func cborArray(items ...[]byte) []byte {
	return append(head(0x80, uint64(len(items))), bytes.Join(items, nil)...)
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

func tag18(content []byte) []byte { return append([]byte{0xd2}, content...) }

func sigStructure(protected, payload []byte) []byte {
	return cborArray(cborText("Signature1"), cborBytes(protected), cborBytes(nil), cborBytes(payload))
}

// ---- Producer Envelopes ---------------------------------------------------

type envelopeCase struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	CapsuleID   string      `json:"capsule_id"`
	Envelope    string      `json:"envelope"`
	Keys        []string    `json:"keys"`
	Expected    envelopeOut `json:"expected"`
}

type envelopeOut struct {
	OK           bool     `json:"ok"`
	FindingCodes []string `json:"finding_codes"`
	Alg          *int     `json:"alg"`
	PublicKeyHex *string  `json:"public_key_hex"`
}

// envelope builds a Producer Envelope: protected {1: alg, 3: content type,
// 4: kid}, an empty unprotected map, the attached raw Capsule ID, and the
// signature by s over the Sig_structure. mutate edits the signature.
func envelope(alg int, kid, payload []byte, s signer, mutate func([]byte) []byte) []byte {
	protected := cborMap(cborInt(1), cborInt(alg), cborInt(3), cborText(contentType), cborInt(4), cborBytes(kid))
	signature := s.sign(sigStructure(protected, payload))
	if mutate != nil {
		signature = mutate(signature)
	}
	return tag18(cborArray(cborBytes(protected), cborMap(), cborBytes(payload), cborBytes(signature)))
}

func ok(alg int, pub []byte) envelopeOut {
	key := hex.EncodeToString(pub)
	return envelopeOut{OK: true, FindingCodes: []string{}, Alg: &alg, PublicKeyHex: &key}
}

func rejected(code string) envelopeOut {
	return envelopeOut{FindingCodes: []string{code}}
}

func envelopeCorpus() []byte {
	idSum := sha256.Sum256([]byte(labelPrefix + "capsule-id"))
	capsuleID := hex.EncodeToString(idSum[:])
	payload := idSum[:]

	p65 := mldsaSigner(algMLDSA65, "producer/ml-dsa-65")
	p87 := mldsaSigner(algMLDSA87, "producer/ml-dsa-87")
	pEd := edSigner("producer/ed25519")
	unlisted := mldsaSigner(algMLDSA65, "producer/ml-dsa-65-unlisted")
	p44 := mldsaSigner(algMLDSA44, "producer/ml-dsa-44")
	keys := []string{hex.EncodeToString(p65.key()), hex.EncodeToString(p87.key()), hex.EncodeToString(pEd.key())}

	kid65 := thumbprint(p65.key(), false)
	kid87 := thumbprint(p87.key(), false)
	kid87CNSA := thumbprint(p87.key(), true)
	truncate := func(sig []byte) []byte { return sig[:len(sig)-1] }
	flip := func(sig []byte) []byte {
		out := append([]byte(nil), sig...)
		out[100] ^= 0x01
		return out
	}

	cases := []envelopeCase{
		{"mldsa65-valid", "ML-DSA-65 (-49) envelope; kid is the SHA-256 thumbprint of a listed AKP key",
			capsuleID, hex.EncodeToString(envelope(algMLDSA65, kid65, payload, p65, nil)), keys, ok(algMLDSA65, p65.pub())},
		{"mldsa87-valid", "ML-DSA-87 (-50) envelope; kid is the SHA-256 thumbprint",
			capsuleID, hex.EncodeToString(envelope(algMLDSA87, kid87, payload, p87, nil)), keys, ok(algMLDSA87, p87.pub())},
		{"mldsa87-cnsa-valid", "CNSA 2.0 profile: ML-DSA-87 (-50) with a 48-byte SHA-384 thumbprint kid",
			capsuleID, hex.EncodeToString(envelope(algMLDSA87, kid87CNSA, payload, p87, nil)), keys, ok(algMLDSA87, p87.pub())},
		{"ed25519-valid-with-keys", "EdDSA (-8) envelope with the raw key in kid; candidate keys are given and not consulted",
			capsuleID, hex.EncodeToString(envelope(algEdDSA, pEd.pub(), payload, pEd, nil)), keys, ok(algEdDSA, pEd.pub())},
		{"mldsa65-truncated-signature", "ML-DSA-65 signature one byte short of 3309",
			capsuleID, hex.EncodeToString(envelope(algMLDSA65, kid65, payload, p65, truncate)), keys, rejected("envelope_signature_invalid")},
		{"mldsa65-bad-signature", "ML-DSA-65 signature with one bit changed",
			capsuleID, hex.EncodeToString(envelope(algMLDSA65, kid65, payload, p65, flip)), keys, rejected("envelope_signature_invalid")},
		{"mldsa65-okp-key", "alg -49 whose kid is the thumbprint of a listed OKP Ed25519 key: the selected key's kty is not AKP",
			capsuleID, hex.EncodeToString(envelope(algMLDSA65, thumbprint(pEd.key(), false), payload, p65, nil)), keys, rejected("envelope_key_mismatch")},
		{"alg-key-mismatch", "alg -50 whose kid selects the listed AKP key of alg -49: the key's alg is not the envelope's",
			capsuleID, hex.EncodeToString(envelope(algMLDSA87, kid65, payload, p87, nil)), keys, rejected("envelope_key_mismatch")},
		{"mldsa65-key-unresolved", "ML-DSA-65 envelope whose kid matches no candidate key",
			capsuleID, hex.EncodeToString(envelope(algMLDSA65, thumbprint(unlisted.key(), false), payload, unlisted, nil)), keys, rejected("envelope_key_unresolved")},
		{"mldsa65-sha384-kid", "a 48-byte SHA-384 kid with -49: the CNSA 2.0 thumbprint is defined for -50 only",
			capsuleID, hex.EncodeToString(envelope(algMLDSA65, thumbprint(p65.key(), true), payload, p65, nil)), keys, rejected("envelope_kid_invalid")},
		{"mldsa44-algorithm", "a well-formed ML-DSA-44 (-48) envelope, with its key's thumbprint kid and a 2420-byte signature: -48 is registered but not in the profile's algorithm set",
			capsuleID, hex.EncodeToString(envelope(algMLDSA44, thumbprint(p44.key(), false), payload, p44, nil)), keys, rejected("envelope_algorithm_mismatch")},
	}
	return dumpJSON(map[string]interface{}{
		"format_version": "1",
		"profile":        profile + "#envelope-algs",
		"count":          len(cases),
		"cases":          cases,
	})
}

// ---- Record-level verdicts ------------------------------------------------

type recordCase struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	RecordJSON  interface{} `json:"record"`
	Keys        []string    `json:"keys"`
	Expected    recordOut   `json:"expected"`
}

type recordOut struct {
	Verdict string `json:"verdict"`
	// WithoutMLDSA is the verdict a runtime that cannot check ML-DSA
	// signatures gives, when it differs and is not the authored-to-unchecked
	// step every runner already takes.
	WithoutMLDSA string `json:"without_mldsa,omitempty"`
}

// recordCorpus is every ML-DSA alg x kid hash x key_id hash x (the signer's
// thumbprint, another candidate's). A record is authored only when key_id is
// the signer's thumbprint and its envelope and key_id use a hash the alg
// allows: SHA-256 for -49, SHA-256 or SHA-384 for -50.
func recordCorpus() []byte {
	text, id := capsule()
	var cases []recordCase
	for _, alg := range []int{algMLDSA65, algMLDSA87} {
		name := map[int]string{algMLDSA65: "mldsa65", algMLDSA87: "mldsa87"}[alg]
		own := mldsaSigner(alg, "record/"+name)
		other := mldsaSigner(alg, "record/"+name+"-other")
		// The other key comes first, so taking the first candidate fails.
		keys := []string{hex.EncodeToString(other.key()), hex.EncodeToString(own.key())}
		for _, kidSHA384 := range []bool{false, true} {
			signature := hex.EncodeToString(envelope(alg, thumbprint(own.key(), kidSHA384), id, own, nil))
			for _, keyIDSHA384 := range []bool{false, true} {
				for _, named := range []struct {
					label string
					key   signer
				}{{"signer", own}, {"other", other}} {
					var record map[string]interface{}
					if err := json.Unmarshal(text, &record); err != nil {
						panic(err)
					}
					record["signature"] = signature
					record["key_id"] = hex.EncodeToString(thumbprint(named.key.key(), keyIDSHA384))
					verdict := "invalid"
					if named.label == "signer" && (alg == algMLDSA87 || (!kidSHA384 && !keyIDSHA384)) {
						verdict = "authored"
					}
					kidHash, keyIDHash := hashName(kidSHA384), hashName(keyIDSHA384)
					cases = append(cases, recordCase{
						Name:        fmt.Sprintf("%s-kid-%s-keyid-%s-%s", name, kidHash, keyIDHash, named.label),
						Description: fmt.Sprintf("alg %d, %s kid of the signer, key_id the %s thumbprint of the %s key", alg, kidHash, keyIDHash, named.label),
						RecordJSON:  record,
						Keys:        keys,
						Expected:    recordOut{Verdict: verdict},
					})
				}
			}
		}
	}
	cases = append(cases, keyResolutionCases(text, id)...)
	return dumpJSON(map[string]interface{}{
		"format_version": "1",
		"profile":        profile + "#envelope-algs",
		"count":          len(cases),
		"cases":          cases,
	})
}

// keyResolutionCases are the record verdicts AAC -07 Key discovery sets apart:
// a kid no candidate matches is unchecked (a check that could not run), unless
// key_id is known not to name that key; a candidate with the wrong alg, and a
// signature that fails under the matching key, are invalid.
func keyResolutionCases(text, id []byte) []recordCase {
	own65 := mldsaSigner(algMLDSA65, "record/mldsa65")
	other65 := mldsaSigner(algMLDSA65, "record/mldsa65-other")
	own87 := mldsaSigner(algMLDSA87, "record/mldsa87")
	keys65 := []string{hex.EncodeToString(other65.key()), hex.EncodeToString(own65.key())}
	record := func(signature, keyID []byte) map[string]interface{} {
		var r map[string]interface{}
		if err := json.Unmarshal(text, &r); err != nil {
			panic(err)
		}
		r["signature"] = hex.EncodeToString(signature)
		r["key_id"] = hex.EncodeToString(keyID)
		return r
	}
	signed65 := envelope(algMLDSA65, thumbprint(own65.key(), false), id, own65, nil)
	signed87 := envelope(algMLDSA87, thumbprint(own87.key(), false), id, own87, nil)
	altered := envelope(algMLDSA65, thumbprint(own65.key(), false), id, own65, func(sig []byte) []byte {
		out := append([]byte(nil), sig...)
		out[len(out)-1] ^= 0x01
		return out
	})
	// alg -49 whose kid is the thumbprint of the -50 key: that candidate
	// matches kid but has another alg.
	crossed := envelope(algMLDSA65, thumbprint(own87.key(), false), id, own65, nil)
	return []recordCase{
		{"mldsa65-key-unresolved", "alg -49, no candidate keys: the signature could not be checked",
			record(signed65, thumbprint(own65.key(), false)), []string{}, recordOut{Verdict: "unchecked"}},
		{"mldsa65-key-unresolved-wrong-candidate", "alg -49, only another key as candidate: the signature could not be checked",
			record(signed65, thumbprint(own65.key(), false)), keys65[:1], recordOut{Verdict: "unchecked"}},
		{"mldsa87-key-unresolved-keyid-sha384", "alg -50, sha256 kid, sha384 key_id of the signer, no candidate keys: the signature could not be checked",
			record(signed87, thumbprint(own87.key(), true)), []string{}, recordOut{Verdict: "unchecked"}},
		{"mldsa65-key-unresolved-keyid-other", "alg -49, no candidate keys, key_id the sha256 thumbprint of another key: under kid's own hash it does not name kid's key",
			record(signed65, thumbprint(other65.key(), false)), []string{}, recordOut{Verdict: "invalid"}},
		{"mldsa65-key-unresolved-keyid-sha384", "alg -49, no candidate keys, key_id a sha384 thumbprint, which -49 does not allow",
			record(signed65, thumbprint(own65.key(), true)), []string{}, recordOut{Verdict: "invalid"}},
		{"mldsa65-signature-altered", "alg -49, the signer's key supplied, the signature's last byte flipped: it does not verify",
			record(altered, thumbprint(own65.key(), false)), keys65, recordOut{Verdict: "invalid", WithoutMLDSA: "unchecked"}},
		{"mldsa65-key-mismatch", "alg -49 whose kid is the thumbprint of a -50 key, which is the candidate: the matching key has another alg",
			record(crossed, thumbprint(own87.key(), false)), []string{hex.EncodeToString(own87.key())}, recordOut{Verdict: "invalid"}},
	}
}

func hashName(sha384 bool) string {
	if sha384 {
		return "sha384"
	}
	return "sha256"
}

// ---- Re-anchor chain ------------------------------------------------------

// RFC 9162 hashes.
func leafHash(entry []byte) []byte {
	sum := sha256.Sum256(append([]byte{0x00}, entry...))
	return sum[:]
}

func nodeHash(left, right []byte) []byte {
	sum := sha256.Sum256(append(append([]byte{0x01}, left...), right...))
	return sum[:]
}

// receipt builds an RFC 9942 COSE Receipt (vds RFC9162_SHA256) for entry as
// leaf 0 of a two-leaf tree whose other leaf is a fixed label digest:
// protected {1: alg, 4: kid (when kid is non-nil), 395: 1}, unprotected
// {396: {-1: [bstr .cbor [2, 0, [sibling]]]}}, a detached payload, and the
// signature by s over the Sig_structure of the tree root.
func receipt(alg int, kid, entry []byte, s signer, mutate func([]byte) []byte) []byte {
	other := sha256.Sum256([]byte(labelPrefix + "other-leaf"))
	sibling := leafHash(other[:])
	root := nodeHash(leafHash(entry), sibling)
	entries := [][]byte{cborInt(1), cborInt(alg), cborInt(395), cborInt(1)}
	if kid != nil {
		entries = append(entries, cborInt(4), cborBytes(kid))
	}
	protected := cborMap(entries...)
	proof := cborArray(cborInt(2), cborInt(0), cborArray(cborBytes(sibling)))
	unprotected := cborMap(cborInt(396), cborMap(cborInt(-1), cborArray(cborBytes(proof))))
	signature := s.sign(sigStructure(protected, root))
	if mutate != nil {
		signature = mutate(signature)
	}
	return tag18(cborArray(cborBytes(protected), unprotected, []byte{0xf6}, cborBytes(signature)))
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

func capsule() (text []byte, id []byte) { return capsuleWithout("") }

// capsuleWithout is capsule without the member named omit, under its own ID.
func capsuleWithout(omit string) (text []byte, id []byte) {
	body := map[string]interface{}{
		"action_id":           "reanchor-vector",
		"action_type":         "decide",
		"canonicalization_id": "jcs",
		"developer":           "agent@v1",
		"disposition": map[string]interface{}{
			"approver": "policy", "decision": "accept", "human_disposed": false, "verdict_class": "executed",
		},
		"format_version": "4",
		"operator":       "EXAMPLE-OPERATOR",
		"provenance":     "gate",
		"spec_version":   "draft-mih-scitt-agent-action-capsule-05",
		"timestamp":      "2026-01-15T00:00:00Z",
	}
	delete(body, omit)
	sum := sha256.Sum256(jcs(body))
	body["capsule_id"] = hex.EncodeToString(sum[:])
	return jcs(body), sum[:]
}

func statement(subjectDigest []byte, issuedAt string) (text []byte, digest []byte) {
	body := map[string]interface{}{
		"subject": map[string]interface{}{
			"type": "agent-action-capsule", "digest_alg": "SHA-256", "digest": hex.EncodeToString(subjectDigest),
		},
		"issuer":    "reanchorer.example",
		"issued_at": issuedAt,
	}
	text = jcs(body)
	sum := sha256.Sum256(text)
	return text, sum[:]
}

type chainStatement struct {
	JSON    string `json:"json"`
	Receipt string `json:"receipt"`
}

type chainHop struct {
	Kind   string `json:"kind"`
	Digest string `json:"digest"`
	Alg    int    `json:"alg"`
}

type chainFinding struct {
	Code string `json:"code"`
	Hop  int    `json:"hop"`
}

type chainOut struct {
	OK       bool           `json:"ok"`
	Hops     []chainHop     `json:"hops"`
	Findings []chainFinding `json:"findings"`
}

type chainCase struct {
	Name           string           `json:"name"`
	Description    string           `json:"description"`
	Capsule        string           `json:"capsule"`
	CapsuleReceipt string           `json:"capsule_receipt"`
	Statements     []chainStatement `json:"statements"`
	Expected       chainOut         `json:"expected"`
}

func reanchorCorpus() []byte {
	tsEd := edSigner("transparency-service/ed25519")
	ts65 := mldsaSigner(algMLDSA65, "transparency-service/ml-dsa-65")
	ts87 := mldsaSigner(algMLDSA87, "transparency-service/ml-dsa-87")
	untrusted := mldsaSigner(algMLDSA65, "transparency-service/ml-dsa-65-untrusted")
	// A deployed witness signs with a text kid: the UTF-8 bytes of its
	// 16-character key id, not a thumbprint.
	textKid := []byte("19a9ab3e02fad55c")
	trusted := []string{hex.EncodeToString(tsEd.key()), hex.EncodeToString(ts65.key()), hex.EncodeToString(ts87.key())}

	const issuedAt = "2029-06-01T00:00:00Z"
	capsuleText, capsuleID := capsule()
	capsuleHex := hex.EncodeToString(capsuleID)
	stmtText, stmtDigest := statement(capsuleID, issuedAt)
	stmtHex := hex.EncodeToString(stmtDigest)
	wrongSubject := sha256.Sum256([]byte(labelPrefix + "not-the-capsule"))
	badText, badDigest := statement(wrongSubject[:], issuedAt)
	// A statement over the first statement whose subject claims the
	// Capsule's type, which a verifier refuses: a statement is named by type
	// agent-action-capsule-reanchor (vectors/cnsa-sha384/reanchor).
	outerText, outerDigest := statement(stmtDigest, issuedAt)
	localText, localDigest := statement(capsuleID, "2029-06-01T02:00:00+02:00")
	noTimeText, noTimeID := capsuleWithout("timestamp")
	overNoTimeText, overNoTimeDigest := statement(noTimeID, issuedAt)

	kid := func(s signer, sha384 bool) []byte { return thumbprint(s.key(), sha384) }
	flip := func(sig []byte) []byte {
		out := append([]byte(nil), sig...)
		out[10] ^= 0x01
		return out
	}
	truncate := func(sig []byte) []byte { return sig[:len(sig)-1] }

	originalNoKid := receipt(algEdDSA, nil, capsuleID, tsEd, nil)
	stmt := func(text []byte, r []byte) []chainStatement {
		return []chainStatement{{JSON: string(text), Receipt: hex.EncodeToString(r)}}
	}
	full := func(alg int) chainOut {
		return chainOut{OK: true, Hops: []chainHop{{"reanchor_statement", stmtHex, alg}, {"capsule", capsuleHex, algEdDSA}}, Findings: []chainFinding{}}
	}
	brokenAt := func(code string, hop int, hops ...chainHop) chainOut {
		if hops == nil {
			hops = []chainHop{}
		}
		return chainOut{Hops: hops, Findings: []chainFinding{{code, hop}}}
	}

	cases := []chainCase{
		{"pos-ed25519-to-mldsa65", "an Ed25519 receipt without kid, re-anchored by a statement whose receipt is ML-DSA-65 with a thumbprint kid",
			string(capsuleText), hex.EncodeToString(originalNoKid),
			stmt(stmtText, receipt(algMLDSA65, kid(ts65, false), stmtDigest, ts65, nil)), full(algMLDSA65)},
		{"pos-ed25519-to-mldsa87-cnsa", "the same chain re-anchored under the CNSA 2.0 profile: ML-DSA-87 with a SHA-384 thumbprint kid",
			string(capsuleText), hex.EncodeToString(originalNoKid),
			stmt(stmtText, receipt(algMLDSA87, kid(ts87, true), stmtDigest, ts87, nil)), full(algMLDSA87)},
		{"pos-original-receipt-with-kid", "the original Ed25519 receipt carries the OKP thumbprint kid",
			string(capsuleText), hex.EncodeToString(receipt(algEdDSA, kid(tsEd, false), capsuleID, tsEd, nil)),
			stmt(stmtText, receipt(algMLDSA65, kid(ts65, false), stmtDigest, ts65, nil)), full(algMLDSA65)},
		{"pos-original-receipt-text-kid", "the original Ed25519 receipt carries a 16-byte text kid, not a thumbprint: treated as absent, and the trusted Ed25519 key verifies it (AAC -07, Receipt key identification)",
			string(capsuleText), hex.EncodeToString(receipt(algEdDSA, textKid, capsuleID, tsEd, nil)),
			stmt(stmtText, receipt(algMLDSA65, kid(ts65, false), stmtDigest, ts65, nil)), full(algMLDSA65)},
		{"neg-subject-digest-mismatch", "the statement's receipt verifies but its subject names other bytes: trust stops after hop 0",
			string(capsuleText), hex.EncodeToString(originalNoKid),
			stmt(badText, receipt(algMLDSA65, kid(ts65, false), badDigest, ts65, nil)),
			brokenAt("subject_digest_mismatch", 0, chainHop{"reanchor_statement", hex.EncodeToString(badDigest), algMLDSA65})},
		{"neg-statement-receipt-kid-missing", "the statement's ML-DSA-65 receipt carries no kid",
			string(capsuleText), hex.EncodeToString(originalNoKid),
			stmt(stmtText, receipt(algMLDSA65, nil, stmtDigest, ts65, nil)), brokenAt("receipt_kid_missing", 0)},
		{"neg-statement-receipt-key-unresolved", "the statement's receipt kid names a key the verifier does not trust",
			string(capsuleText), hex.EncodeToString(originalNoKid),
			stmt(stmtText, receipt(algMLDSA65, kid(untrusted, false), stmtDigest, untrusted, nil)), brokenAt("receipt_key_unresolved", 0)},
		{"neg-statement-receipt-alg-key-mismatch", "receipt alg -50 whose kid selects the trusted ML-DSA-65 key",
			string(capsuleText), hex.EncodeToString(originalNoKid),
			stmt(stmtText, receipt(algMLDSA87, kid(ts65, false), stmtDigest, ts87, nil)), brokenAt("receipt_key_mismatch", 0)},
		{"neg-statement-receipt-mldsa65-okp-key", "receipt alg -49 whose kid selects the trusted OKP Ed25519 key",
			string(capsuleText), hex.EncodeToString(originalNoKid),
			stmt(stmtText, receipt(algMLDSA65, kid(tsEd, false), stmtDigest, ts65, nil)), brokenAt("receipt_key_mismatch", 0)},
		{"neg-statement-receipt-truncated-signature", "the statement's ML-DSA-65 receipt signature is one byte short; receipt_invalid is the code for any receipt that does not verify",
			string(capsuleText), hex.EncodeToString(originalNoKid),
			stmt(stmtText, receipt(algMLDSA65, kid(ts65, false), stmtDigest, ts65, truncate)), brokenAt("receipt_invalid", 0)},
		{"neg-statement-receipt-mldsa65-sha384-kid", "an ML-DSA-65 receipt whose kid is the 48-byte SHA-384 thumbprint of the trusted key: SHA-384 is for -50 only",
			string(capsuleText), hex.EncodeToString(originalNoKid),
			stmt(stmtText, receipt(algMLDSA65, kid(ts65, true), stmtDigest, ts65, nil)), brokenAt("receipt_kid_invalid", 0)},
		{"neg-statement-receipt-text-kid", "the statement's ML-DSA-65 receipt carries a 16-byte text kid: a statement receipt must carry a thumbprint",
			string(capsuleText), hex.EncodeToString(originalNoKid),
			stmt(stmtText, receipt(algMLDSA65, textKid, stmtDigest, ts65, nil)), brokenAt("receipt_kid_invalid", 0)},
		{"neg-original-receipt-thumbprint-kid-unresolved", "the original Ed25519 receipt carries a 32-byte thumbprint kid of a key the verifier does not trust, though the trusted Ed25519 key signed it: a thumbprint-length kid is still resolved, not ignored",
			string(capsuleText), hex.EncodeToString(receipt(algEdDSA, kid(untrusted, false), capsuleID, tsEd, nil)),
			stmt(stmtText, receipt(algMLDSA65, kid(ts65, false), stmtDigest, ts65, nil)),
			brokenAt("receipt_key_unresolved", 1, chainHop{"reanchor_statement", stmtHex, algMLDSA65})},
		{"neg-statement-subject-claims-capsule-type", "a second statement re-anchors the first, and its subject names the first by digest but with the Capsule's type",
			string(capsuleText), hex.EncodeToString(originalNoKid),
			append(stmt(outerText, receipt(algMLDSA87, kid(ts87, false), outerDigest, ts87, nil)),
				stmt(stmtText, receipt(algMLDSA65, kid(ts65, false), stmtDigest, ts65, nil))...),
			brokenAt("subject_digest_mismatch", 0, chainHop{"reanchor_statement", hex.EncodeToString(outerDigest), algMLDSA87})},
		{"neg-original-receipt-invalid", "the statement verifies; the original Ed25519 receipt's signature has one bit changed",
			string(capsuleText), hex.EncodeToString(receipt(algEdDSA, nil, capsuleID, tsEd, flip)),
			stmt(stmtText, receipt(algMLDSA65, kid(ts65, false), stmtDigest, ts65, nil)),
			brokenAt("receipt_invalid", 1, chainHop{"reanchor_statement", stmtHex, algMLDSA65})},
		{"neg-statement-issued-at-not-utc", "the statement's receipt verifies, but its issued_at has the offset +02:00: issued_at is an RFC 3339 UTC timestamp",
			string(capsuleText), hex.EncodeToString(originalNoKid),
			stmt(localText, receipt(algMLDSA65, kid(ts65, false), localDigest, ts65, nil)), brokenAt("statement_malformed", 0)},
		{"neg-capsule-fails-verification", "every receipt and digest verifies and the Capsule ID recomputes, but the Capsule has no timestamp, a REQUIRED member: the chain ends at a Capsule that passes Verification",
			string(noTimeText), hex.EncodeToString(receipt(algEdDSA, nil, noTimeID, tsEd, nil)),
			stmt(overNoTimeText, receipt(algMLDSA65, kid(ts65, false), overNoTimeDigest, ts65, nil)),
			brokenAt("capsule_malformed", 1, chainHop{"reanchor_statement", hex.EncodeToString(overNoTimeDigest), algMLDSA65})},
	}
	return dumpJSON(map[string]interface{}{
		"format_version": "1",
		"profile":        profile + "#reanchoring",
		"trusted_keys":   trusted,
		"count":          len(cases),
		"cases":          cases,
	})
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

const readme = `# Post-quantum Producer Envelope and re-anchoring vectors

These vectors exercise draft-mih-scitt-agent-action-capsule-07: the Producer
Envelope algorithm set of "Signature algorithms" (EdDSA -8, ML-DSA-65 -49,
ML-DSA-87 -50, RFC 9964), the CNSA 2.0 profile, the AKP thumbprint ` + "`kid`" + `
(RFC 9679), and the receipt key identification of "Cross-algorithm
re-anchoring".

## Derivation

` + "`go/cmd/pq_vectors`" + ` writes this directory with Go 1.27's ` + "`crypto/mldsa`" + `. It imports
no implementation from this repository: CBOR, JCS, thumbprints, RFC 9162 trees and
the COSE structures are written there from their specifications, and every
expected result by hand from the draft. Keys come from public labels
(SHA-256 of ` + "`aac-pq-vectors/<label>`" + ` as the 32-byte ML-DSA or Ed25519 seed)
and are test material only. ML-DSA signatures use the deterministic variant,
so the directory regenerates byte for byte:

    cd go && GOWORK=off go run ./cmd/pq_vectors

The Go test ` + "`go/cmd/pq_vectors`" + ` fails if the committed files differ from a
fresh run, and ` + "`go/envelope`" + ` and ` + "`go/reanchor`" + ` verify every case.

## envelope/vectors.json

Each case gives ` + "`capsule_id`" + `, the ` + "`envelope`" + ` (hex), ` + "`keys`" + ` (the candidate
COSE_Key public keys the caller supplies, hex) and ` + "`expected`" + `: ` + "`ok`" + `,
` + "`finding_codes`" + `, the verified ` + "`alg`" + ` and the authenticated ` + "`public_key_hex`" + `
(the raw Ed25519 key, or the AKP ` + "`pub`" + `). Each negative fails at exactly one
stage:

| Case | Stage | Code |
|---|---|---|
| mldsa44-algorithm | alg | envelope_algorithm_mismatch |
| mldsa65-sha384-kid | kid length | envelope_kid_invalid |
| mldsa65-truncated-signature | signature length | envelope_signature_invalid |
| mldsa65-key-unresolved | key selection | envelope_key_unresolved |
| mldsa65-okp-key | key type | envelope_key_mismatch |
| alg-key-mismatch | key alg | envelope_key_mismatch |
| mldsa65-bad-signature | signature | envelope_signature_invalid |

## record/vectors.json

Record-level verdicts: each case gives a ` + "`record`" + ` (a Capsule carrying the
hex Producer Envelope in ` + "`signature`" + ` and a hex ` + "`key_id`" + `), the candidate
` + "`keys`" + ` and ` + "`expected.verdict`" + `. For -49 and -50 it holds every ` + "`kid`" + ` hash
and ` + "`key_id`" + ` hash (SHA-256, SHA-384), with ` + "`key_id`" + ` the thumbprint of the
signer or of the other candidate. A record is ` + "`authored`" + ` only when ` + "`key_id`" + `
names the signer and, for -49, both hashes are SHA-256; every other case
with a matching candidate is ` + "`invalid`" + `. The two hashes of a -50 record need
not match. The ` + "`*-key-unresolved*`" + `, ` + "`*-signature-altered`" + ` and
` + "`*-key-mismatch`" + ` cases cover key resolution: a ` + "`kid`" + ` no candidate
matches is ` + "`unchecked`" + ` (a check that could not run, AAC -07 Key discovery)
when ` + "`key_id`" + ` could name that key, and ` + "`invalid`" + ` when it cannot (a
length the algorithm does not allow, or a value other than ` + "`kid`" + ` under
` + "`kid`" + `'s hash). The verdicts are the values the libraries' record
verification returns; only the verdict is compared, not error messages.

A runtime with no ML-DSA verifier (the Python and TypeScript libraries on some
platforms) reports ` + "`unchecked`" + ` for a record that passes every other check
and stops only at the signature itself; a ` + "`key_id`" + ` that does not name the
matching candidate stays ` + "`invalid`" + `. Such a runtime compares
` + "`expected.without_mldsa`" + ` when a case gives it, and otherwise reads an
expected ` + "`authored`" + ` as ` + "`unchecked`" + `; ` + "`expected.verdict`" + ` is for a runtime
that verifies ML-DSA.

## reanchor/vectors.json

` + "`trusted_keys`" + ` are the Transparency Service keys the verifier trusts. Each case
gives the Capsule (JSON text), its original receipt, the Re-anchor Statements
newest first (JSON text and receipt) and ` + "`expected`" + `: ` + "`ok`" + `, the ` + "`hops`" + `
verified from the newest backward up to the first break, and the finding that
broke the chain with the hop it broke at (0 is the newest statement, the last
hop is the Capsule).

Receipts are RFC 9942 COSE Receipts with vds RFC9162_SHA256 over a two-leaf
tree. The leaf entry is the 32 octets of the registered digest: the raw
Capsule ID, or the SHA-256 of the statement's JCS bytes. That convention is
these vectors'; how a Transparency Service forms its leaf is the receipt
profile's concern. A Re-anchor Statement's receipt must carry a protected
thumbprint ` + "`kid`" + `, 32 bytes (SHA-256), or 48 (SHA-384) with -50 only; the
original receipt may lack one, or carry one that is not a thumbprint length
for its alg (a witness's text key id), and is then tried under each trusted
key of the type its alg fixes. ` + "`receipt_invalid`" + ` is the code for any receipt that does not
verify, so the truncated-signature case shows only that such a receipt is
refused. At the Capsule the chain recomputes the Capsule ID, runs the Class 1
checks of the Capsule without a store, and verifies its receipt.
` + "`capsule_malformed`" + ` is the code for a Capsule that fails any of the first two;
one case shows it, and ` + "`vectors/capsule`" + ` covers the Class 1 checks.

The positive chains here have one statement; the one two-statement case is a
negative, a subject that names a statement under the Capsule's type. A
statement is named by type ` + "`agent-action-capsule-reanchor`" + `, and the
positive two-statement chain is in ` + "`vectors/cnsa-sha384/reanchor`" + `.

## same-key/vectors.json

draft-mih-zhang-agent-disclosure-bundle-04, ` + "`composed/v1`" + ` Joins: a ` + "`same_key`" + ` join
links two members when their keys are one public key. A root record names an
ML-DSA-87 key by its SHA-256 or its SHA-384 COSE Key Thumbprint, and the join
compares the key under which the producer signature verified, as its SHA-256
thumbprint, never the ` + "`key_id`" + ` string. Each case gives ` + "`keys`" + ` (the candidate
COSE_Key public keys, hex), the ` + "`composed`" + ` block (two artifact members, each a
one-record Bundle whose root record carries ` + "`signature`" + ` and ` + "`key_id`" + `, joined on
` + "`same_key`" + ` with the declared state ` + "`agree`" + `) and ` + "`expect`" + `: the composed digest,
each member's body and digest, composition closure, and the join's derived
state (absent when not derivable), result and key sources, with each
member's reported key (its root record's ` + "`key_id`" + `) on a join that derives
` + "`unjoined`" + `. A ` + "`key_id`" + ` names the key that verified in the hash its own length
selects, which need not be the envelope ` + "`kid`" + `'s:

| Case | Keys | Derived |
|---|---|---|
| same-key-sha256-sha384-agree | one key, named by both thumbprints | agree |
| same-key-different-keys-unjoined | two keys, both signatures verify | unjoined |
| same-key-key-id-hash-differs-from-kid | one key; b's kid SHA-384, its key_id SHA-256 | agree |
| same-key-key-id-names-another-key | b's key_id names a key other than the one that verified | not derivable (b: none) |

The last two cases join the members on a ` + "`pre_agreed_identifier`" + ` under distinct
observers and custody domains, and add ` + "`expect.corroboration`" + ` (Observers: two
members whose producer signatures verify under one public key are redundant):

| Case | Keys | Corroboration |
|---|---|---|
| one-signer-two-thumbprints-redundant | one key, named by both thumbprints | redundant (same_key) |
| two-signers-corroborating | two keys, both signatures verify | corroborating, custody declared |

## Who runs these

` + "`envelope/`" + ` and ` + "`record/`" + ` are run by Go, Python, TypeScript and Rust;
` + "`reanchor/`" + ` by Go (` + "`go/reanchor`" + `); ` + "`same-key/`" + ` by Go (` + "`go/bundle`" + `), Python,
TypeScript and Rust.
`
