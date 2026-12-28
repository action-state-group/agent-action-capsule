// SPDX-License-Identifier: BSD-3-Clause

package main

// This file writes vectors/cnsa-sha384/: Capsules, Producer Envelopes and
// re-anchor chains under the CNSA 2.0 profile's SHA-384 digests
// (draft-mih-scitt-agent-action-capsule-08, Signature algorithms: a Capsule
// declaring digest_alg "SHA-384" has a 96-hex Capsule ID and SHA-384 JSON
// digests, its envelopes are ML-DSA-87 with a 48-byte kid over a 48-byte
// payload under application/agent-action-capsule-id-sha384, and a typed
// digest names each artifact under its own algorithm).

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"strings"
)

const (
	cnsaProfile       = "draft-mih-scitt-agent-action-capsule-08"
	contentTypeSHA384 = "application/agent-action-capsule-id-sha384"
	sha256Name        = "SHA-256"
	sha384Name        = "SHA-384"
	capsuleTypeName   = "agent-action-capsule"
	reanchorTypeName  = "agent-action-capsule-reanchor"
)

// GenerateCNSA returns every file of vectors/cnsa-sha384/ by its slash path.
func GenerateCNSA() map[string][]byte {
	files := map[string][]byte{
		"README.md":             []byte(cnsaReadme),
		"capsule/vectors.json":  cnsaCapsuleCorpus(),
		"envelope/vectors.json": cnsaEnvelopeCorpus(),
		"reanchor/vectors.json": cnsaReanchorCorpus(),
		"record/vectors.json":   cnsaRecordCorpus(),
	}
	files["manifest.json"] = dumpJSON(map[string]interface{}{
		"set":     "cnsa-sha384",
		"profile": cnsaProfile,
		"corpora": map[string]string{
			"capsule":  "capsule/vectors.json",
			"envelope": "envelope/vectors.json",
			"reanchor": "reanchor/vectors.json",
			"record":   "record/vectors.json",
		},
		"generator": "go/cmd/pq_vectors",
	})
	files["SHA256SUMS"] = sums(files)
	return files
}

// hexDigest is the lowercase-hex digest of data under alg.
func hexDigest(alg string, data []byte) string {
	if alg == sha384Name {
		sum := sha512.Sum384(data)
		return hex.EncodeToString(sum[:])
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func labelDigest(alg, label string) string {
	return hexDigest(alg, []byte(labelPrefix+label))
}

// ---- Capsules -------------------------------------------------------------

// baseCapsule is a minimal Capsule that passes every Class 1 check: no
// effect, no chain. sha384 adds the digest_alg declaration.
func baseCapsule(action string, sha384 bool) map[string]interface{} {
	body := map[string]interface{}{
		"action_id":           action,
		"action_type":         "decide",
		"canonicalization_id": "jcs",
		"developer":           "agent@v1",
		"disposition": map[string]interface{}{
			"approver": "policy", "decision": "accept", "human_disposed": false, "verdict_class": "executed",
		},
		"format_version": "4",
		"operator":       "EXAMPLE-OPERATOR",
		"spec_version":   "draft-mih-scitt-agent-action-capsule-05",
		"timestamp":      "2026-12-01T00:00:00Z",
	}
	if sha384 {
		body["digest_alg"] = sha384Name
	}
	return body
}

// seal sets capsule_id to the digest of the Capsule's JCS bytes under alg,
// whatever the Capsule declares, so a negative can carry a mismatched one,
// and returns the JSON text and the ID.
func seal(body map[string]interface{}, alg string) ([]byte, string) {
	delete(body, "capsule_id")
	id := hexDigest(alg, jcs(body))
	body["capsule_id"] = id
	return jcs(body), id
}

func declaredAlg(body map[string]interface{}) string {
	if body["digest_alg"] == sha384Name {
		return sha384Name
	}
	return sha256Name
}

// confirmed adds a confirmed Effect Record whose response_digest is a label
// digest under alg.
func confirmed(body map[string]interface{}, alg string) map[string]interface{} {
	body["effect"] = map[string]interface{}{
		"effect_attestation": "gate_executed",
		"response_digest":    labelDigest(alg, "response"),
		"status":             "confirmed",
		"type":               "write_order",
	}
	return body
}

func chained(body map[string]interface{}, parent string) map[string]interface{} {
	body["chain"] = map[string]interface{}{"parent_capsule_id": parent, "relation": "follows"}
	return body
}

func cites(body map[string]interface{}, refs ...map[string]interface{}) map[string]interface{} {
	list := make([]interface{}, len(refs))
	for i, ref := range refs {
		list[i] = ref
	}
	body["references"] = list
	return body
}

func typed(kind, alg, digest string) map[string]interface{} {
	return map[string]interface{}{"type": kind, "digest_alg": alg, "digest": digest}
}

type capsuleCase struct {
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Capsule     string     `json:"capsule"`
	Store       []string   `json:"store"`
	Expected    capsuleOut `json:"expected"`
}

type capsuleOut struct {
	OK                  bool              `json:"ok"`
	ErrorCodes          []string          `json:"error_codes"`
	CapsuleIDRecomputed *string           `json:"capsule_id_recomputed"`
	Derived             map[string]string `json:"derived"`
}

// derive is the assurance a verifier derives from body under the draft's
// rules, read with the digest algorithm body declares: effect_mode
// "confirmed" needs a response_digest of that algorithm's length, and
// cross_party_rung "acknowledged_receipt" a counterparty_ref of it.
func derive(body map[string]interface{}) map[string]string {
	alg := declaredAlg(body)
	isDigest := func(v interface{}) bool {
		s, ok := v.(string)
		return ok && len(s) == len(hexDigest(alg, nil)) && strings.Trim(s, "0123456789abcdef") == ""
	}
	derived := map[string]string{"attestation_mode": "self_attested", "effect_mode": "not_applicable", "ledger_mode": "standalone"}
	if effect, ok := body["effect"].(map[string]interface{}); ok && effect["status"] != "planned" {
		derived["effect_mode"] = "dispatched_unconfirmed"
		if effect["status"] == "confirmed" && isDigest(effect["response_digest"]) {
			derived["effect_mode"] = "confirmed"
		}
	}
	if _, ok := body["chain"]; ok {
		derived["ledger_mode"] = "chained"
	}
	if crossParty, ok := body["cross_party"].(map[string]interface{}); ok {
		derived["cross_party_rung"] = "unilateral_fallback"
		if correlator, _ := crossParty["correlator"].(string); isDigest(crossParty["counterparty_ref"]) && correlator != "" {
			derived["cross_party_rung"] = "acknowledged_receipt"
		}
	}
	return derived
}

func valid(id string) capsuleOut {
	return capsuleOut{OK: true, ErrorCodes: []string{}, CapsuleIDRecomputed: &id}
}

func invalid(recomputed *string, codes ...string) capsuleOut {
	return capsuleOut{ErrorCodes: codes, CapsuleIDRecomputed: recomputed}
}

func cnsaCapsuleCorpus() []byte {
	var cases []capsuleCase
	add := func(name, description string, text []byte, store [][]byte, expected capsuleOut) {
		texts := []string{}
		for _, s := range store {
			texts = append(texts, string(s))
		}
		var body map[string]interface{}
		if err := json.Unmarshal(text, &body); err != nil {
			panic(err)
		}
		expected.Derived = derive(body)
		cases = append(cases, capsuleCase{name, description, string(text), texts, expected})
	}

	minimal, minimalID := seal(baseCapsule("cnsa-minimal", true), sha384Name)
	add("pos-sha384-capsule", "digest_alg SHA-384: the Capsule ID is the 96-hex SHA-384 of the JCS bytes",
		minimal, nil, valid(minimalID))

	effectBody := confirmed(baseCapsule("cnsa-effect", true), sha384Name)
	effectBody["assurance"] = map[string]interface{}{
		"attestation_mode": "self_attested", "effect_mode": "confirmed", "ledger_mode": "standalone",
	}
	effect, effectID := seal(effectBody, sha384Name)
	add("pos-sha384-confirmed-effect", "a confirmed effect whose response_digest is a 96-hex SHA-384 JSON digest, claiming effect_mode confirmed, which the verifier derives",
		effect, nil, valid(effectID))

	crossPartyBody := baseCapsule("cnsa-cross-party", true)
	crossPartyBody["cross_party"] = map[string]interface{}{
		"counterparty_ref": labelDigest(sha384Name, "counterparty"), "correlator": "exchange-1",
	}
	crossParty, crossPartyID := seal(crossPartyBody, sha384Name)
	add("pos-sha384-cross-party", "a cross_party block whose counterparty_ref is a 96-hex SHA-384 JSON digest: the derived rung is acknowledged_receipt",
		crossParty, nil, valid(crossPartyID))

	parentText, parentID := seal(baseCapsule("cnsa-parent", true), sha384Name)
	childText, childID := seal(chained(baseCapsule("cnsa-child", true), parentID), sha384Name)
	add("pos-sha384-chain", "a SHA-384 Capsule chained to a SHA-384 parent, checked against a store holding both",
		childText, [][]byte{parentText, childText}, valid(childID))

	_, oldID := seal(baseCapsule("sha256-stream-last", false), sha256Name)
	crossText, crossID := seal(cites(baseCapsule("cnsa-first", true), typed(capsuleTypeName, sha256Name, oldID)), sha384Name)
	add("pos-sha384-cites-sha256", "the first SHA-384 Capsule of a new chain cites the last SHA-256 Capsule of the old one by a typed SHA-256 reference",
		crossText, nil, valid(crossID))

	mixedText, mixedID := seal(chained(baseCapsule("cnsa-mixed", true), oldID), sha384Name)
	add("neg-mixed-chain-sha384-over-sha256", "a SHA-384 Capsule whose chain parent is a SHA-256 Capsule ID: a chain never mixes digest algorithms",
		mixedText, nil, invalid(&mixedID, "chain_digest_alg_mixed"))

	reverseText, reverseID := seal(chained(baseCapsule("sha256-over-sha384", false), parentID), sha256Name)
	add("neg-mixed-chain-sha256-over-sha384", "a SHA-256 Capsule whose chain parent is a SHA-384 Capsule ID",
		reverseText, nil, invalid(&reverseID, "chain_digest_alg_mixed"))

	// A malformed ID does not stop the computation (check 1): the ID recomputed
	// under the declared algorithm differs from the carried one (check 2).
	shortBody := baseCapsule("cnsa-wrong-length", true)
	shortID := hexDigest(sha384Name, jcs(shortBody))
	shortText, _ := seal(shortBody, sha256Name)
	add("neg-sha384-declared-64-hex-id", "digest_alg SHA-384 with a 64-hex capsule_id (the SHA-256 of the same bytes): the wrong length for the declared algorithm",
		shortText, nil, invalid(&shortID, "capsule_id_malformed", "capsule_id_mismatch"))

	untypedBody := baseCapsule("untyped-sha384", false)
	untypedID := hexDigest(sha256Name, jcs(untypedBody))
	untypedText, _ := seal(untypedBody, sha384Name)
	add("neg-untyped-sha384-id", "no digest_alg and a 96-hex capsule_id that is the SHA-384 of the bytes: an undeclared SHA-384 Capsule ID is not read by its length",
		untypedText, nil, invalid(&untypedID, "capsule_id_malformed", "capsule_id_mismatch"))

	wrongBody := baseCapsule("cnsa-mismatch", true)
	wrongBody["capsule_id"] = labelDigest(sha384Name, "not-this-capsule")
	wrongText := jcs(wrongBody)
	delete(wrongBody, "capsule_id")
	wrongRecomputed := hexDigest(sha384Name, jcs(wrongBody))
	add("neg-sha384-id-mismatch", "a well-formed 96-hex capsule_id that is not the SHA-384 of the bytes",
		wrongText, nil, invalid(&wrongRecomputed, "capsule_id_mismatch"))

	explicitBody := baseCapsule("explicit-sha256", false)
	explicitBody["digest_alg"] = sha256Name
	explicitText, _ := seal(explicitBody, sha256Name)
	add("neg-digest-alg-explicit-sha256", "digest_alg \"SHA-256\": SHA-256 is never declared, so each Capsule ID has one form",
		explicitText, nil, invalid(nil, "digest_alg_unsupported"))

	unknownBody := baseCapsule("sha512", false)
	unknownBody["digest_alg"] = "SHA-512"
	unknownText, _ := seal(unknownBody, sha256Name)
	add("neg-digest-alg-unsupported", "digest_alg \"SHA-512\": the error a verifier gives for a digest algorithm it does not implement, as a verifier without the CNSA 2.0 profile gives for \"SHA-384\"",
		unknownText, nil, invalid(nil, "digest_alg_unsupported"))

	mixedEffectText, mixedEffectID := seal(confirmed(baseCapsule("cnsa-mixed-effect", true), sha256Name), sha384Name)
	add("neg-sha384-confirmed-sha256-response", "a SHA-384 Capsule whose confirmed effect carries a 64-hex SHA-256 response_digest: one Capsule does not mix digest algorithms",
		mixedEffectText, nil, invalid(&mixedEffectID, "confirmed_without_response"))

	refShortText, refShortID := seal(cites(baseCapsule("cnsa-ref-short", true), typed(capsuleTypeName, sha384Name, oldID)), sha384Name)
	add("neg-reference-sha384-64-hex", "a references entry typed agent-action-capsule/SHA-384 whose digest is 64 hex",
		refShortText, nil, invalid(&refShortID, "reference_malformed"))

	dupText, dupID := seal(cites(chained(baseCapsule("cnsa-dup", true), parentID), typed(capsuleTypeName, sha384Name, parentID)), sha384Name)
	add("neg-reference-duplicates-sha384-parent", "a references entry naming the SHA-384 chain parent under its own algorithm duplicates chain.parent_capsule_id",
		dupText, nil, invalid(&dupID, "reference_duplicates_chain_parent"))

	return dumpJSON(map[string]interface{}{
		"format_version": "1",
		"profile":        cnsaProfile + "#envelope-algs",
		"count":          len(cases),
		"cases":          cases,
	})
}

// ---- Producer Envelopes ---------------------------------------------------

type cnsaEnvelopeCase struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	CapsuleID   string      `json:"capsule_id"`
	DigestAlg   string      `json:"digest_alg"`
	Envelope    string      `json:"envelope"`
	Keys        []string    `json:"keys"`
	Expected    envelopeOut `json:"expected"`
}

func typedEnvelope(alg int, ct string, kid, payload []byte, s signer) []byte {
	protected := cborMap(cborInt(1), cborInt(alg), cborInt(3), cborText(ct), cborInt(4), cborBytes(kid))
	signature := s.sign(sigStructure(protected, payload))
	return tag18(cborArray(cborBytes(protected), cborMap(), cborBytes(payload), cborBytes(signature)))
}

func cnsaEnvelopeCorpus() []byte {
	id384 := labelDigest(sha384Name, "capsule-id")
	id256 := labelDigest(sha256Name, "capsule-id")
	raw384, _ := hex.DecodeString(id384)
	raw256, _ := hex.DecodeString(id256)

	p87 := mldsaSigner(algMLDSA87, "producer/ml-dsa-87")
	p65 := mldsaSigner(algMLDSA65, "producer/ml-dsa-65")
	pEd := edSigner("producer/ed25519")
	keys := []string{hex.EncodeToString(p65.key()), hex.EncodeToString(p87.key()), hex.EncodeToString(pEd.key())}
	kid87CNSA := thumbprint(p87.key(), true)

	hexOf := func(b []byte) string { return hex.EncodeToString(b) }
	cases := []cnsaEnvelopeCase{
		{"sha384-mldsa87-valid", "CNSA 2.0: a 48-byte SHA-384 Capsule ID under the SHA-384 content type, ML-DSA-87 with a 48-byte thumbprint kid",
			id384, sha384Name, hexOf(typedEnvelope(algMLDSA87, contentTypeSHA384, kid87CNSA, raw384, p87)), keys, ok(algMLDSA87, p87.pub())},
		{"sha384-mldsa87-sha256-kid", "a SHA-384 Capsule ID signed with -50 under a 32-byte SHA-256 thumbprint kid",
			id384, sha384Name, hexOf(typedEnvelope(algMLDSA87, contentTypeSHA384, thumbprint(p87.key(), false), raw384, p87)), keys, rejected("envelope_profile_mismatch")},
		{"sha384-mldsa65", "a SHA-384 Capsule ID signed with ML-DSA-65 (-49)",
			id384, sha384Name, hexOf(typedEnvelope(algMLDSA65, contentTypeSHA384, thumbprint(p65.key(), false), raw384, p65)), keys, rejected("envelope_profile_mismatch")},
		{"sha384-ed25519", "a SHA-384 Capsule ID signed with EdDSA (-8)",
			id384, sha384Name, hexOf(typedEnvelope(algEdDSA, contentTypeSHA384, pEd.pub(), raw384, pEd)), keys, rejected("envelope_profile_mismatch")},
		{"sha384-under-sha256-content-type", "a 48-byte SHA-384 payload under the SHA-256 content type: the payload is untyped",
			id384, sha384Name, hexOf(typedEnvelope(algMLDSA87, contentType, kid87CNSA, raw384, p87)), keys, rejected("envelope_content_type_mismatch")},
		{"sha256-under-sha384-content-type", "a SHA-256 Capsule ID in an envelope under the SHA-384 content type: the error a verifier without the profile also gives",
			id256, sha256Name, hexOf(typedEnvelope(algMLDSA87, contentTypeSHA384, kid87CNSA, raw256, p87)), keys, rejected("envelope_content_type_mismatch")},
		{"sha384-payload-truncated", "the SHA-384 content type over the first 32 bytes of the SHA-384 Capsule ID",
			id384, sha384Name, hexOf(typedEnvelope(algMLDSA87, contentTypeSHA384, kid87CNSA, raw384[:32], p87)), keys, rejected("envelope_payload_mismatch")},
		{"untyped-sha384-id", "a valid SHA-384 envelope checked against its 96-hex Capsule ID typed as SHA-256: an ID is never typed by its length",
			id384, sha256Name, hexOf(typedEnvelope(algMLDSA87, contentTypeSHA384, kid87CNSA, raw384, p87)), keys, rejected("capsule_id_malformed")},
	}
	return dumpJSON(map[string]interface{}{
		"format_version": "1",
		"profile":        cnsaProfile + "#envelope-algs",
		"count":          len(cases),
		"cases":          cases,
	})
}

// ---- Record-level verdicts ------------------------------------------------

type cnsaRecordCase struct {
	Name        string        `json:"name"`
	Description string        `json:"description"`
	Record      interface{}   `json:"record"`
	Keys        []string      `json:"keys"`
	Expected    cnsaRecordOut `json:"expected"`
}

type cnsaRecordOut struct {
	Verdict string `json:"verdict"`
	// WithoutProfile is the verdict of a verifier that does not implement the
	// profile. It never reads a SHA-384 record as a SHA-256 one.
	WithoutProfile string `json:"without_profile"`
}

// cnsaRecordCorpus is the record-level verdict of signed records that declare
// a digest_alg: the envelope is checked over the Capsule ID under the declared
// algorithm, whatever capsule_id the record carries.
func cnsaRecordCorpus() []byte {
	p87 := mldsaSigner(algMLDSA87, "record/mldsa87")
	p65 := mldsaSigner(algMLDSA65, "record/mldsa65")
	other := mldsaSigner(algMLDSA87, "record/mldsa87-other")
	pEd := edSigner("record/ed25519")
	keys := []string{hex.EncodeToString(other.key()), hex.EncodeToString(p65.key()), hex.EncodeToString(p87.key())}
	kid384, kid256 := thumbprint(p87.key(), true), thumbprint(p87.key(), false)
	kid65 := thumbprint(p65.key(), false)

	// body is the signed content; a nil declared leaves digest_alg out.
	body := func(declared interface{}) map[string]interface{} {
		b := baseCapsule("cnsa-record", false)
		if declared != nil {
			b["digest_alg"] = declared
		}
		return b
	}
	rawID := func(alg string, b map[string]interface{}) []byte {
		id, err := hex.DecodeString(hexDigest(alg, jcs(b)))
		if err != nil {
			panic(err)
		}
		return id
	}
	record := func(b map[string]interface{}, id, signature, keyID []byte) map[string]interface{} {
		out := map[string]interface{}{"capsule_id": hex.EncodeToString(id)}
		for name, member := range b {
			out[name] = member
		}
		if signature != nil {
			out["signature"] = hex.EncodeToString(signature)
			out["key_id"] = hex.EncodeToString(keyID)
		}
		return out
	}

	sha384 := body(sha384Name)
	id384, id256 := rawID(sha384Name, sha384), rawID(sha256Name, sha384)
	right := typedEnvelope(algMLDSA87, contentTypeSHA384, kid384, id384, p87)
	overSHA256 := typedEnvelope(algEdDSA, contentType, pEd.pub(), id256, pEd)
	changed := body(sha384Name)
	changed["operator"] = "ANOTHER-OPERATOR"
	plain := body(nil)
	plain384, plain256 := rawID(sha384Name, plain), rawID(sha256Name, plain)
	edOver := func(b map[string]interface{}) map[string]interface{} {
		id := rawID(sha256Name, b)
		return record(b, id, typedEnvelope(algEdDSA, contentType, pEd.pub(), id, pEd), pEd.pub())
	}
	// jcs writes no null, so its place is held by a string.
	nullText := bytes.Replace(jcs(body("null")), []byte(`"digest_alg":"null"`), []byte(`"digest_alg":null`), 1)
	nullID, _ := hex.DecodeString(hexDigest(sha256Name, nullText))
	withNull := body(nil)
	withNull["digest_alg"] = nil

	refused := cnsaRecordOut{"invalid", "invalid"}
	cases := []cnsaRecordCase{
		{"sha384-mldsa87", "a SHA-384 record signed as the profile says: -50, a 48-byte kid, the SHA-384 content type and Capsule ID",
			record(sha384, id384, right, kid384), keys, cnsaRecordOut{"authored", "invalid"}},
		{"sha384-mldsa87-keyid-sha256", "the same envelope; key_id is the SHA-256 thumbprint of the same key",
			record(sha384, id384, right, kid256), keys, cnsaRecordOut{"authored", "invalid"}},
		{"sha384-mldsa87-keyid-other", "the same envelope; key_id is another candidate's thumbprint",
			record(sha384, id384, right, thumbprint(other.key(), true)), keys, refused},
		{"sha384-mldsa87-key-unresolved", "the same record with no candidate key for its kid: a verifier with the profile could not check the signature",
			record(sha384, id384, right, kid384), keys[:2], cnsaRecordOut{"unchecked", "invalid"}},
		{"sha384-mldsa87-content-changed", "the same envelope and carried capsule_id on a record whose operator was changed: the ID is recomputed, never read",
			record(changed, id384, right, kid384), keys, refused},
		{"sha384-mldsa87-carried-id-wrong", "the rightly signed record carrying another capsule_id: the signature verdict does not read it, and the Class 1 check refuses the record",
			record(sha384, rawID(sha384Name, changed), right, kid384), keys, cnsaRecordOut{"authored", "invalid"}},
		{"sha384-mldsa87-kid-sha256", "a SHA-384 record signed with -50 under a 32-byte kid",
			record(sha384, id384, typedEnvelope(algMLDSA87, contentTypeSHA384, kid256, id384, p87), kid256), keys, refused},
		{"sha384-mldsa65", "a SHA-384 record signed with ML-DSA-65 (-49) over its SHA-384 Capsule ID",
			record(sha384, id384, typedEnvelope(algMLDSA65, contentTypeSHA384, kid65, id384, p65), kid65), keys, refused},
		{"sha384-ed25519", "a SHA-384 record signed with EdDSA (-8) over its SHA-384 Capsule ID",
			record(sha384, id384, typedEnvelope(algEdDSA, contentTypeSHA384, pEd.pub(), id384, pEd), pEd.pub()), keys, refused},
		{"sha384-ed25519-over-sha256", "a SHA-384 record whose EdDSA envelope is over the SHA-256 of its content",
			record(sha384, id384, overSHA256, pEd.pub()), keys, refused},
		{"sha384-ed25519-over-sha256-64-hex-id", "the same envelope, and capsule_id is that SHA-256: the declaration, not the ID's length, says which digest the record uses",
			record(sha384, id256, overSHA256, pEd.pub()), keys, refused},
		{"sha384-mldsa87-over-sha256", "a SHA-384 record whose -50 envelope, with a 48-byte kid, is over the SHA-256 of its content",
			record(sha384, id384, typedEnvelope(algMLDSA87, contentType, kid384, id256, p87), kid384), keys, refused},
		{"undeclared-sha384-id", "no digest_alg, and an envelope over the SHA-384 of the content: a record that declares nothing is a SHA-256 one",
			record(plain, plain384, typedEnvelope(algMLDSA87, contentTypeSHA384, kid384, plain384, p87), kid384), keys, refused},
		{"explicit-sha256", "digest_alg \"SHA-256\", which is never declared, with an EdDSA envelope over the SHA-256 Capsule ID",
			edOver(body(sha256Name)), keys, refused},
		{"unknown-sha512", "digest_alg \"SHA-512\" with an EdDSA envelope over the SHA-256 of the content",
			edOver(body("SHA-512")), keys, refused},
		{"null-digest-alg", "digest_alg null with an EdDSA envelope over the SHA-256 of the content: a null member is a declaration",
			record(withNull, nullID, typedEnvelope(algEdDSA, contentType, pEd.pub(), nullID, pEd), pEd.pub()), keys, refused},
		{"sha384-unsigned", "a SHA-384 record with neither signature nor key_id",
			record(sha384, id384, nil, nil), keys, cnsaRecordOut{"unclaimed", "unclaimed"}},
		{"sha256-ed25519", "control: the same content with no digest_alg, signed with EdDSA over its SHA-256 Capsule ID",
			record(plain, plain256, typedEnvelope(algEdDSA, contentType, pEd.pub(), plain256, pEd), pEd.pub()), keys, cnsaRecordOut{"authored", "authored"}},
	}
	return dumpJSON(map[string]interface{}{
		"format_version": "1",
		"profile":        cnsaProfile + "#envelope-algs",
		"count":          len(cases),
		"cases":          cases,
	})
}

// ---- Re-anchor chains -----------------------------------------------------

// reanchorStatement is a Re-anchor Statement over subject, declaring
// digest_alg SHA-384 when alg is SHA-384 and with issued_at distinguishing
// statements, and its digest under alg.
func reanchorStatement(subject map[string]interface{}, alg, issuedAt string) ([]byte, []byte) {
	body := map[string]interface{}{
		"subject":   subject,
		"issuer":    "reanchorer.example",
		"issued_at": issuedAt,
	}
	if alg != sha256Name {
		body["digest_alg"] = alg
	}
	text := jcs(body)
	digest, _ := hex.DecodeString(hexDigest(alg, text))
	return text, digest
}

type cnsaHop struct {
	Kind      string `json:"kind"`
	Digest    string `json:"digest"`
	DigestAlg string `json:"digest_alg"`
	Alg       int    `json:"alg"`
}

type cnsaChainOut struct {
	OK       bool           `json:"ok"`
	Hops     []cnsaHop      `json:"hops"`
	Findings []chainFinding `json:"findings"`
}

type cnsaChainCase struct {
	Name           string           `json:"name"`
	Description    string           `json:"description"`
	Capsule        string           `json:"capsule"`
	CapsuleReceipt string           `json:"capsule_receipt"`
	Statements     []chainStatement `json:"statements"`
	Expected       cnsaChainOut     `json:"expected"`
}

func cnsaReanchorCorpus() []byte {
	tsEd := edSigner("transparency-service/ed25519")
	ts87 := mldsaSigner(algMLDSA87, "transparency-service/ml-dsa-87")
	trusted := []string{hex.EncodeToString(tsEd.key()), hex.EncodeToString(ts87.key())}
	kid87 := thumbprint(ts87.key(), true)

	capsule384Text, capsule384ID := seal(baseCapsule("cnsa-reanchor", true), sha384Name)
	capsule384, _ := hex.DecodeString(capsule384ID)
	capsule256Text, capsule256ID := seal(baseCapsule("sha256-reanchor", false), sha256Name)
	capsule256, _ := hex.DecodeString(capsule256ID)

	receipt87 := func(entry []byte) string { return hex.EncodeToString(receipt(algMLDSA87, kid87, entry, ts87, nil)) }
	receiptEd := func(entry []byte) string { return hex.EncodeToString(receipt(algEdDSA, nil, entry, tsEd, nil)) }
	one := func(text []byte, digest []byte) []chainStatement {
		return []chainStatement{{JSON: string(text), Receipt: receipt87(digest)}}
	}
	hop := func(kind string, digest []byte, alg string, sigAlg int) cnsaHop {
		return cnsaHop{kind, hex.EncodeToString(digest), alg, sigAlg}
	}
	full := func(hops ...cnsaHop) cnsaChainOut {
		return cnsaChainOut{OK: true, Hops: hops, Findings: []chainFinding{}}
	}
	brokenAt := func(code string, at int, hops ...cnsaHop) cnsaChainOut {
		if hops == nil {
			hops = []cnsaHop{}
		}
		return cnsaChainOut{Hops: hops, Findings: []chainFinding{{code, at}}}
	}

	// A SHA-384 statement over the SHA-384 Capsule, every receipt -50.
	s384Text, s384 := reanchorStatement(typed(capsuleTypeName, sha384Name, capsule384ID), sha384Name, "2029-06-01T00:00:00Z")
	// A SHA-384 statement over a SHA-256 Capsule: the migration of old evidence.
	sOverOldText, sOverOld := reanchorStatement(typed(capsuleTypeName, sha256Name, capsule256ID), sha384Name, "2029-06-01T00:00:00Z")
	// A SHA-256 statement over the SHA-256 Capsule, re-anchored by a SHA-384
	// statement that names it with the statement type.
	innerText, inner := reanchorStatement(typed(capsuleTypeName, sha256Name, capsule256ID), sha256Name, "2029-06-01T00:00:00Z")
	outerText, outer := reanchorStatement(typed(reanchorTypeName, sha256Name, hex.EncodeToString(inner)), sha384Name, "2034-06-01T00:00:00Z")
	// Negatives.
	mixedText, mixed := reanchorStatement(typed(capsuleTypeName, sha256Name, hexDigest(sha256Name, jcs(baseCapsule("cnsa-reanchor", true)))), sha384Name, "2029-06-01T00:00:00Z")
	shortText, short := reanchorStatement(typed(capsuleTypeName, sha384Name, capsule384ID[:64]), sha384Name, "2029-06-01T00:00:00Z")
	untypedText, untyped := reanchorStatement(typed(capsuleTypeName, sha256Name, capsule384ID), sha384Name, "2029-06-01T00:00:00Z")
	outerWrongAlgText, outerWrongAlg := reanchorStatement(typed(reanchorTypeName, sha384Name, hexDigest(sha384Name, innerText)), sha384Name, "2034-06-01T00:00:00Z")
	unsupportedBody := map[string]interface{}{
		"subject": typed(capsuleTypeName, sha384Name, capsule384ID), "issuer": "reanchorer.example",
		"issued_at": "2029-06-01T00:00:00Z", "digest_alg": "SHA-512",
	}
	unsupportedText := jcs(unsupportedBody)
	unsupportedDigest, _ := hex.DecodeString(hexDigest(sha384Name, unsupportedText))

	cases := []cnsaChainCase{
		{"pos-sha384-capsule-sha384-statement", "a SHA-384 Capsule with an ML-DSA-87 receipt over its 48-byte ID, re-anchored by a SHA-384 statement under an ML-DSA-87 receipt",
			string(capsule384Text), receipt87(capsule384), one(s384Text, s384),
			full(hop("reanchor_statement", s384, sha384Name, algMLDSA87), hop("capsule", capsule384, sha384Name, algMLDSA87))},
		{"pos-sha256-capsule-sha384-statement", "a SHA-256 Capsule with an Ed25519 receipt, re-anchored by a SHA-384 statement whose subject names it under SHA-256: a re-anchor chain crosses algorithms hop by hop",
			string(capsule256Text), receiptEd(capsule256), one(sOverOldText, sOverOld),
			full(hop("reanchor_statement", sOverOld, sha384Name, algMLDSA87), hop("capsule", capsule256, sha256Name, algEdDSA))},
		{"pos-two-statements-reanchor-type", "a SHA-384 statement re-anchors a SHA-256 statement, naming it with type agent-action-capsule-reanchor and SHA-256",
			string(capsule256Text), receiptEd(capsule256),
			append(one(outerText, outer), one(innerText, inner)...),
			full(hop("reanchor_statement", outer, sha384Name, algMLDSA87), hop("reanchor_statement", inner, sha256Name, algMLDSA87), hop("capsule", capsule256, sha256Name, algEdDSA))},
		{"neg-subject-names-sha384-capsule-under-sha256", "the subject names a SHA-384 Capsule by a SHA-256 digest of its bytes: a typed digest uses the artifact's own algorithm",
			string(capsule384Text), receipt87(capsule384), one(mixedText, mixed),
			brokenAt("subject_digest_mismatch", 0, hop("reanchor_statement", mixed, sha384Name, algMLDSA87))},
		{"neg-subject-sha384-64-hex", "the subject is typed SHA-384 but its digest is 64 hex",
			string(capsule384Text), receipt87(capsule384), one(shortText, short),
			brokenAt("subject_digest_mismatch", 0, hop("reanchor_statement", short, sha384Name, algMLDSA87))},
		{"neg-subject-untyped-sha384", "the subject carries the 96-hex SHA-384 Capsule ID typed as SHA-256",
			string(capsule384Text), receipt87(capsule384), one(untypedText, untyped),
			brokenAt("subject_digest_mismatch", 0, hop("reanchor_statement", untyped, sha384Name, algMLDSA87))},
		{"neg-statement-subject-wrong-alg", "the newer statement names a SHA-256 statement by the SHA-384 digest of its bytes",
			string(capsule256Text), receiptEd(capsule256),
			append(one(outerWrongAlgText, outerWrongAlg), one(innerText, inner)...),
			brokenAt("subject_digest_mismatch", 0, hop("reanchor_statement", outerWrongAlg, sha384Name, algMLDSA87))},
		{"neg-statement-digest-alg-unsupported", "a statement declaring digest_alg SHA-512",
			string(capsule384Text), receipt87(capsule384), []chainStatement{{JSON: string(unsupportedText), Receipt: receipt87(unsupportedDigest)}},
			brokenAt("statement_malformed", 0)},
	}
	return dumpJSON(map[string]interface{}{
		"format_version": "1",
		"profile":        cnsaProfile + "#reanchoring",
		"trusted_keys":   trusted,
		"count":          len(cases),
		"cases":          cases,
	})
}

const cnsaReadme = `# CNSA 2.0 SHA-384 digest vectors

These vectors exercise the CNSA 2.0 profile of
draft-mih-scitt-agent-action-capsule-08 ("Signature algorithms"): a Capsule
that declares ` + "`digest_alg: \"SHA-384\"`" + ` has a 96-hex SHA-384 Capsule ID and
SHA-384 JSON digests; its Producer Envelopes are ML-DSA-87 (-50) with a
48-byte SHA-384 thumbprint ` + "`kid`" + ` over the 48-byte ID under the media type
` + "`application/agent-action-capsule-id-sha384`" + `; a chain never mixes digest
algorithms; and every typed digest names its artifact under that artifact's
own algorithm, with ` + "`agent-action-capsule-reanchor`" + ` naming a Re-anchor
Statement. SHA-256 stays the default, and SHA-256 is never declared.

## Derivation

` + "`go/cmd/pq_vectors`" + ` writes this directory beside ` + "`vectors/pq-mldsa/`" + `,
with the same keys, CBOR, JCS, thumbprints and receipts, from Go's standard
library and ` + "`crypto/mldsa`" + `, importing no implementation from this repository:

    cd go && GOWORK=off go run ./cmd/pq_vectors

The Go test ` + "`go/cmd/pq_vectors`" + ` fails if the committed files differ from a
fresh run; ` + "`go/verify`" + `, ` + "`go/envelope`" + ` and ` + "`go/reanchor`" + ` verify every case, and
the Python, TypeScript and Rust tests of ` + "`vectors/pq-mldsa/record`" + ` verify
` + "`record/vectors.json`" + `.

## capsule/vectors.json

Class 1 verification. Each case gives the Capsule (JSON text), the store of
Capsules the chain checks run against (empty: no store), and ` + "`expected`" + `:
` + "`ok`" + `, the codes of the error findings in order, and the recomputed
Capsule ID (null where none is computed). The negatives cover a mixed chain in
both directions, a wrong-length ID, an untyped SHA-384 ID, an explicit
` + "`\"SHA-256\"`" + ` declaration, an unsupported ` + "`digest_alg`" + ` (the error a verifier
without the profile gives), a SHA-256 ` + "`response_digest`" + ` in a SHA-384 Capsule,
and typed references.

## envelope/vectors.json

As ` + "`vectors/pq-mldsa/envelope`" + `, with ` + "`digest_alg`" + `: the type of
` + "`capsule_id`" + ` the caller passes, from the Capsule's declaration.

## reanchor/vectors.json

As ` + "`vectors/pq-mldsa/reanchor`" + `, with each hop's ` + "`digest_alg`" + `. The leaf
entry is the raw registered digest, 32 or 48 octets. The receipt tree is
RFC9162_SHA256: the receipt's tree hash is the receipt profile's, which this
document does not define.

## record/vectors.json

As ` + "`vectors/pq-mldsa/record`" + `, for records that declare a ` + "`digest_alg`" + `. A
record's producer signature is checked over the Capsule ID under the declared
algorithm; the carried ` + "`capsule_id`" + ` is not read. ` + "`expected.verdict`" + ` is that of a
verifier with the profile, and ` + "`expected.without_profile`" + ` that of one without
it, which grades every signed record that declares a ` + "`digest_alg`" + ` invalid.

## The SHA-256 corpus

Every SHA-256 vector in this repository is unchanged by the profile and keeps
its result; ` + "`scripts/check.sh`" + ` runs them all.

## Not covered here

Python, TypeScript and Rust do not yet implement the profile. They reject a
SHA-384 Capsule at check 1 as ` + "`digest_alg_unsupported`" + `, compute no Capsule
ID for it and grade a signed one invalid.

The Go bundle and settlement verifiers read SHA-256 Capsule IDs only. A bundle
that holds a SHA-384 record fails on that record's identity; strict mode still
reports the record's own signature verdict. A settlement check refuses an
envelope over a SHA-384 Capsule ID.
`
