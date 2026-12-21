// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
)

// Evidence Request -05 signature-algorithm vectors: replies, refusals, a
// retention commitment and an unavailable-window statement signed with
// Ed25519, ML-DSA-65 and ML-DSA-87 (draft-mih-agent-evidence-request-05,
// "Signature Algorithms"). The keys are those of vectors/pq-mldsa/ (the same
// labels, so the same seeds), and every expected result is written by hand
// from the draft.

const (
	erDraft             = "draft-mih-agent-evidence-request-05"
	evidenceRequestFile = "signature-algorithms.json"
)

// erSignedMembers is each kind's signed members as -05 lists them; a
// commitment signs every member but sig.
var erSignedMembers = map[string][]string{
	"envelope": {"profile", "alg", "request_digest", "subject", "derivation", "anchor", "artifact_digest",
		"verification", "responder", "issued_at"},
	"refusal":   {"alg", "issued_at", "reason", "request_digest"},
	"statement": {"alg", "end", "reason_class", "start"},
}

var erKeyMember = map[string]string{"envelope": "responder", "refusal": "key_id", "commitment": "responder", "statement": "key_id"}

func erSigningInput(kind string, object map[string]interface{}) []byte {
	signed := map[string]interface{}{}
	if kind == "commitment" {
		for name, value := range object {
			if name != "sig" {
				signed[name] = value
			}
		}
	} else {
		for _, name := range erSignedMembers[kind] {
			if value, present := object[name]; present {
				signed[name] = value
			}
		}
	}
	return jcs(signed)
}

type erCase struct {
	ID           string                 `json:"id"`
	Section      []string               `json:"section"`
	Description  string                 `json:"description"`
	Kind         string                 `json:"kind"`
	Object       map[string]interface{} `json:"object"`
	SigningInput string                 `json:"signing_input"`
	AcceptedKeys []string               `json:"accepted_keys"`
	Expect       erExpect               `json:"expect"`
}

type erExpect struct {
	Result string  `json:"result"`
	Alg    *string `json:"alg"`
}

type erKey struct {
	Label      string `json:"label"`
	Alg        string `json:"alg"`
	COSEKeyHex string `json:"cose_key_hex"`
	KeyID      string `json:"key_id"`
}

func erLabelDigest(label string) string {
	sum := sha256.Sum256([]byte(labelPrefix + "evidence-request/" + label))
	return hex.EncodeToString(sum[:])
}

// EvidenceRequestCorpus is vectors/evidence-request/signature-algorithms.json.
func EvidenceRequestCorpus() []byte {
	ed := edSigner("producer/ed25519")
	p65 := mldsaSigner(algMLDSA65, "producer/ml-dsa-65")
	p87 := mldsaSigner(algMLDSA87, "producer/ml-dsa-87")
	unlisted := mldsaSigner(algMLDSA65, "producer/ml-dsa-65-unlisted")
	keyID := map[string]string{
		"ed25519":   hex.EncodeToString(ed.pub()),
		"ml-dsa-65": hex.EncodeToString(thumbprint(p65.key(), false)),
		"ml-dsa-87": hex.EncodeToString(thumbprint(p87.key(), false)),
	}
	keys := map[string]erKey{
		"ed25519":   {"producer/ed25519", "Ed25519", hex.EncodeToString(ed.key()), keyID["ed25519"]},
		"ml-dsa-65": {"producer/ml-dsa-65", "ML-DSA-65", hex.EncodeToString(p65.key()), keyID["ml-dsa-65"]},
		"ml-dsa-87": {"producer/ml-dsa-87", "ML-DSA-87", hex.EncodeToString(p87.key()), keyID["ml-dsa-87"]},
	}
	all := []string{"ed25519", "ml-dsa-65", "ml-dsa-87"}

	requestDigest := erLabelDigest("request")
	artifact := []byte("evidence-request signature-algorithm vector artifact")
	artifactSum := sha256.Sum256(artifact)

	refusal := func(alg, key string) map[string]interface{} {
		object := map[string]interface{}{"request_digest": requestDigest, "reason": "no_such_subject",
			"issued_at": "2026-12-21T00:00:00Z", "key_id": key}
		if alg != "" {
			object["alg"] = alg
		}
		return object
	}
	envelope := func(alg, key string) map[string]interface{} {
		object := map[string]interface{}{
			"request_digest": requestDigest, "subject": map[string]interface{}{"record": erLabelDigest("record")},
			"anchor": map[string]interface{}{"digest": erLabelDigest("anchor")}, "artifact_digest": hex.EncodeToString(artifactSum[:]),
			"responder": key, "issued_at": "2026-12-21T00:00:00Z",
			"artifact": base64.RawURLEncoding.EncodeToString(artifact),
		}
		if alg != "" {
			object["alg"] = alg
		}
		return object
	}
	commitment := func(alg, key string) map[string]interface{} {
		return map[string]interface{}{"evidence_stream": "vector-stream", "subject": map[string]interface{}{"record": erLabelDigest("record")},
			"until": "2027-12-21T00:00:00Z", "answers_within": "PT1H", "responder": key, "alg": alg}
	}
	statement := func(alg, key string) map[string]interface{} {
		return map[string]interface{}{"start": "2026-12-20T10:00:00Z", "end": "2026-12-20T11:00:00Z",
			"reason_class": "outage", "key_id": key, "alg": alg}
	}
	// signed signs object as kind with s, then applies mutate to the signed
	// object (a tamper after signing) and edit to the signature.
	signed := func(kind string, object map[string]interface{}, s signer, mutate func(map[string]interface{}), edit func([]byte) []byte) map[string]interface{} {
		sig := s.sign(erSigningInput(kind, object))
		if edit != nil {
			sig = edit(sig)
		}
		object["sig"] = hex.EncodeToString(sig)
		if mutate != nil {
			mutate(object)
		}
		return object
	}
	alg := func(a string) *string { return &a }
	verified := func(a string) erExpect { return erExpect{"verified", alg(a)} }
	failed := erExpect{Result: "failed"}
	unverified := erExpect{Result: "unverified"}
	truncate := func(sig []byte) []byte { return sig[:len(sig)-1] }
	flip := func(sig []byte) []byte {
		out := append([]byte(nil), sig...)
		out[100] ^= 0x01
		return out
	}
	sigAlgs := "5.2 Signature Algorithms"

	type spec struct {
		id, description, kind string
		object                map[string]interface{}
		accepted              []string
		expect                erExpect
		section               []string
	}
	specs := []spec{
		{"pos-refusal-ml-dsa-65", "A refusal signed with ML-DSA-65; key_id is the SHA-256 thumbprint of the accepted AKP key.",
			"refusal", signed("refusal", refusal("ML-DSA-65", keyID["ml-dsa-65"]), p65, nil, nil), all, verified("ML-DSA-65"),
			[]string{sigAlgs, "5.7 Signed Refusal Members"}},
		{"pos-refusal-ml-dsa-87", "A refusal signed with ML-DSA-87.",
			"refusal", signed("refusal", refusal("ML-DSA-87", keyID["ml-dsa-87"]), p87, nil, nil), all, verified("ML-DSA-87"),
			[]string{sigAlgs, "5.7 Signed Refusal Members"}},
		{"pos-envelope-ml-dsa-65", "An artifact envelope signed with ML-DSA-65; artifact travels beside the signed members.",
			"envelope", signed("envelope", envelope("ML-DSA-65", keyID["ml-dsa-65"]), p65, nil, nil), all, verified("ML-DSA-65"),
			[]string{sigAlgs, "5.6 Artifact Envelope Members"}},
		{"pos-envelope-ml-dsa-87", "An artifact envelope signed with ML-DSA-87.",
			"envelope", signed("envelope", envelope("ML-DSA-87", keyID["ml-dsa-87"]), p87, nil, nil), all, verified("ML-DSA-87"),
			[]string{sigAlgs, "5.6 Artifact Envelope Members"}},
		{"pos-refusal-ed25519-no-alg", "A refusal as -04 writes it: no alg, Ed25519, key_id the raw key. It verifies unchanged.",
			"refusal", signed("refusal", refusal("", keyID["ed25519"]), ed, nil, nil), all, verified("Ed25519"),
			[]string{sigAlgs}},
		{"pos-envelope-ed25519-no-alg", "An envelope as -04 writes it: no alg, Ed25519.",
			"envelope", signed("envelope", envelope("", keyID["ed25519"]), ed, nil, nil), all, verified("Ed25519"),
			[]string{sigAlgs}},
		{"pos-refusal-ed25519-explicit-alg", "A refusal with alg Ed25519, signed with it. It verifies under -05; a signer SHOULD omit alg for Ed25519, since an earlier revision's verifier reads it as outside the signature.",
			"refusal", signed("refusal", refusal("Ed25519", keyID["ed25519"]), ed, nil, nil), all, verified("Ed25519"),
			[]string{sigAlgs}},
		{"pos-commitment-ml-dsa-65", "A retention commitment signed with ML-DSA-65; every member but sig is signed.",
			"commitment", signed("commitment", commitment("ML-DSA-65", keyID["ml-dsa-65"]), p65, nil, nil), all, verified("ML-DSA-65"),
			[]string{sigAlgs, "5.8 Retention Commitment Members"}},
		{"pos-statement-ml-dsa-87", "An unavailable-window statement signed with ML-DSA-87.",
			"statement", signed("statement", statement("ML-DSA-87", keyID["ml-dsa-87"]), p87, nil, nil), all, verified("ML-DSA-87"),
			[]string{sigAlgs, "4.7 Unavailable-Window Statements"}},
		{"neg-ml-dsa-65-truncated-signature", "An ML-DSA-65 refusal whose signature is one byte short of 3309.",
			"refusal", signed("refusal", refusal("ML-DSA-65", keyID["ml-dsa-65"]), p65, nil, truncate), all, failed,
			[]string{sigAlgs}},
		{"neg-ml-dsa-87-signature-of-65-length", "alg ML-DSA-87 over a 3309-byte ML-DSA-65 signature.",
			"refusal", signed("refusal", refusal("ML-DSA-87", keyID["ml-dsa-65"]), p65, nil, nil), all, failed,
			[]string{sigAlgs}},
		{"neg-ml-dsa-65-bad-signature", "An ML-DSA-65 refusal with one bit of the signature changed.",
			"refusal", signed("refusal", refusal("ML-DSA-65", keyID["ml-dsa-65"]), p65, nil, flip), all, failed,
			[]string{sigAlgs}},
		{"neg-ml-dsa-65-tampered-reason", "An ML-DSA-65 refusal whose reason was changed after signing.",
			"refusal", signed("refusal", refusal("ML-DSA-65", keyID["ml-dsa-65"]), p65,
				func(o map[string]interface{}) { o["reason"] = "policy_declined" }, nil), all, failed,
			[]string{sigAlgs, "5.4 Signing Input"}},
		{"neg-ml-dsa-65-alg-removed", "An ML-DSA-65 refusal with alg removed after signing: it reads as Ed25519, and its signature is not 64 bytes.",
			"refusal", signed("refusal", refusal("ML-DSA-65", keyID["ml-dsa-65"]), p65,
				func(o map[string]interface{}) { delete(o, "alg") }, nil), all, failed,
			[]string{sigAlgs}},
		{"neg-ed25519-tampered-issued_at", "A refusal as -04 writes it (no alg, Ed25519) whose issued_at was changed after signing.",
			"refusal", signed("refusal", refusal("", keyID["ed25519"]), ed,
				func(o map[string]interface{}) { o["issued_at"] = "2026-12-22T00:00:00Z" }, nil), all, failed,
			[]string{sigAlgs, "5.4 Signing Input"}},
		{"neg-key-id-not-thumbprint", "An ML-DSA-65 refusal whose key_id is the SHA-256 of the raw public key, not its COSE Key Thumbprint: no accepted key has that identifier.",
			"refusal", signed("refusal", refusal("ML-DSA-65", func() string { sum := sha256.Sum256(p65.pub()); return hex.EncodeToString(sum[:]) }()), p65, nil, nil),
			all, unverified, []string{sigAlgs}},
		{"neg-key-not-accepted", "A well-signed ML-DSA-65 refusal under a key the verifier does not accept.",
			"refusal", signed("refusal", refusal("ML-DSA-65", hex.EncodeToString(thumbprint(unlisted.key(), false))), unlisted, nil, nil),
			all, unverified, []string{sigAlgs, "10 Responder Keys"}},
		{"neg-alg-key-mismatch", "alg ML-DSA-65 whose key_id is the thumbprint of the accepted ML-DSA-87 key: the matching key's alg is not the object's.",
			"refusal", signed("refusal", refusal("ML-DSA-65", keyID["ml-dsa-87"]), p65, nil, nil), all, failed,
			[]string{sigAlgs}},
		{"neg-ml-dsa-key-id-names-okp-key", "alg ML-DSA-65 whose key_id is the SHA-256 thumbprint of the accepted Ed25519 key: the matching key's kty is not AKP.",
			"refusal", signed("refusal", refusal("ML-DSA-65", hex.EncodeToString(thumbprint(ed.key(), false))), p65, nil, nil), all, failed,
			[]string{sigAlgs}},
		{"neg-unknown-alg-ml-dsa-44", "alg ML-DSA-44, which -05 does not list, over a valid ML-DSA-65 signature.",
			"refusal", signed("refusal", refusal("ML-DSA-44", keyID["ml-dsa-65"]), p65, nil, nil), all, failed,
			[]string{sigAlgs}},
		{"neg-unknown-alg-miscased", "alg ml-dsa-65: values compare as exact strings.",
			"refusal", signed("refusal", refusal("ml-dsa-65", keyID["ml-dsa-65"]), p65, nil, nil), all, failed,
			[]string{sigAlgs}},
		{"neg-commitment-unknown-alg", "A retention commitment with alg EdDSA, the COSE name, not a -05 value: malformed, whatever its signature.",
			"commitment", signed("commitment", commitment("EdDSA", keyID["ed25519"]), ed, nil, nil), all, failed,
			[]string{sigAlgs, "5.8 Retention Commitment Members"}},
	}

	cases := make([]erCase, len(specs))
	for i, s := range specs {
		cases[i] = erCase{ID: s.id, Section: s.section, Description: s.description, Kind: s.kind, Object: s.object,
			SigningInput: string(erSigningInput(s.kind, s.object)), AcceptedKeys: s.accepted, Expect: s.expect}
	}
	return dumpJSON(map[string]interface{}{
		"draft":       erDraft,
		"provenance":  "spec-derived",
		"corpus":      "signature-algorithms",
		"generator":   "go/cmd/pq_vectors",
		"description": "Replies, refusals, a retention commitment and an unavailable-window statement signed with Ed25519, ML-DSA-65 and ML-DSA-87, and the signatures a verifier must not accept.",
		"notes": map[string]interface{}{
			"keys":          "The keys of vectors/pq-mldsa/: seed = SHA-256 of 'aac-pq-vectors/' + label (32 bytes), ML-DSA keys from that seed (FIPS 204 KeyGen_internal), Ed25519 from it as RFC 8032 secret key. Test material only. ML-DSA signatures are the deterministic variant, so the file regenerates byte for byte.",
			"key_id":        "Ed25519: the raw public key. ML-DSA: the SHA-256 COSE Key Thumbprint (RFC 9679) of cose_key_hex, an AKP key {1: 7, 3: alg, -1: pub}.",
			"signing_input": "RFC 8785 (JCS) of the signed members present: a refusal's alg, issued_at, reason and request_digest; an envelope's members marked signed; a statement's alg, end, reason_class and start; a commitment's every member but sig. alg is signed when present.",
			"accepted_keys": "The names in keys of the public keys the verifier accepts for the signer.",
			"result":        "verified: the signature verifies under an accepted key by the algorithm of alg (expect.alg; absent alg is Ed25519). failed: a reply that failed verification, or for a commitment or statement one that is malformed. unverified: no accepted key has the object's key identifier.",
			"object":        "The object as decoded, JSON members; sig and the key identifier are lowercase hex, artifact base64url without padding.",
		},
		"keys":  keys,
		"count": len(cases),
		"cases": cases,
	})
}
