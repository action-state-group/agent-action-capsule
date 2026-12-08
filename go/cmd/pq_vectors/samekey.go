// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"crypto/sha256"
	"encoding/hex"
)

// ---- same_key joins over ML-DSA record signatures --------------------------
//
// draft-mih-zhang-agent-disclosure-bundle-04, composed/v1 Joins: two members
// have the same key when their keys are one public key. A root record may
// name an ML-DSA-87 key by its SHA-256 or its SHA-384 COSE Key Thumbprint
// (AAC -07, Signature algorithms), and a same_key join compares the key under
// which the producer signature verified, as its SHA-256 thumbprint. The
// expected results are written by hand from that text.

const (
	sameKeyDraft   = "draft-mih-zhang-agent-disclosure-bundle-04"
	sameKeySection = "composed/v1: Joins (same_key; Member keys)"
	// The section of the redundancy cases.
	sameKeyRedundantSection = "composed/v1: Observers (Same custody is redundant, not corroborating)"
)

type sameKeyCase struct {
	ID          string                 `json:"id"`
	Description string                 `json:"description"`
	Section     string                 `json:"section"`
	Keys        []string               `json:"keys"`
	Composed    map[string]interface{} `json:"composed"`
	Expect      sameKeyExpect          `json:"expect"`
}

type sameKeyExpect struct {
	ComposedDigest string               `json:"composed_digest"`
	Members        []sameKeyMember      `json:"members"`
	Closure        string               `json:"composition_closure"`
	Joins          []sameKeyJoinWant    `json:"joins"`
	Corroboration  []sameKeyCorroborate `json:"corroboration,omitempty"`
}

type sameKeyCorroborate struct {
	Members   []string `json:"members"`
	Result    string   `json:"result"`
	Reasons   []string `json:"reasons,omitempty"`
	Report    string   `json:"report,omitempty"`
	Qualifier string   `json:"qualifier,omitempty"`
}

type sameKeyMember struct {
	ID     string `json:"id"`
	Body   string `json:"body"`
	Digest string `json:"digest"`
}

type sameKeyJoinWant struct {
	Members  []string `json:"members"`
	Declared string   `json:"declared"`
	// Derived is absent when the join is not derivable.
	Derived    string          `json:"derived,omitempty"`
	Result     string          `json:"result"`
	KeySources []sameKeySource `json:"key_sources"`
	// Keys is each member's key, reported on a same_key join that derives
	// unjoined: the key_id its root record states, never the thumbprint the
	// join compared.
	Keys []sameKeyReported `json:"keys,omitempty"`
}

type sameKeySource struct {
	Member string `json:"member"`
	Source string `json:"source"`
}

type sameKeyReported struct {
	Member string `json:"member"`
	Key    string `json:"key"`
}

// signedRecord is a Capsule whose producer signature is s's Producer
// Envelope over its Capsule ID, its key_id the SHA-256 or (sha384) SHA-384
// COSE Key Thumbprint of s's key, as the envelope's kid. Neither signature
// nor key_id is in the Capsule ID preimage.
func signedRecord(actionID string, s signer, sha384 bool) map[string]interface{} {
	return signedRecordNaming(actionID, s, sha384, thumbprint(s.key(), sha384))
}

// signedRecordNaming is signedRecord with the envelope's kid in the kidSHA384
// form and keyID as the record's key_id, which a case may set to another
// hash of the key or to another key.
func signedRecordNaming(actionID string, s signer, kidSHA384 bool, keyID []byte) map[string]interface{} {
	record := map[string]interface{}{
		"action_id":           actionID,
		"action_type":         "fyi",
		"assurance":           map[string]interface{}{"attestation_mode": "self_attested", "effect_mode": "not_applicable", "ledger_mode": "standalone"},
		"canonicalization_id": "jcs",
		"developer":           "agent@v1",
		"disposition":         map[string]interface{}{"approver": "policy", "decision": "report", "human_disposed": false, "verdict_class": "not_applicable"},
		"format_version":      "4",
		"operator":            "EXAMPLE-OPERATOR",
		"spec_version":        "draft-mih-scitt-agent-action-capsule-05",
		"timestamp":           "2026-12-01T00:00:00Z",
	}
	id := sha256.Sum256(jcs(record))
	record["capsule_id"] = hex.EncodeToString(id[:])
	kid := thumbprint(s.key(), kidSHA384)
	record["signature"] = hex.EncodeToString(envelope(s.alg, kid, id[:], s, nil))
	record["key_id"] = hex.EncodeToString(keyID)
	return record
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// sameKeyBlock is a composed/v1 block of two artifact members, each a
// Bundle whose one record is its root, under one join with the declared
// state agree.
func sameKeyBlock(a, b, join map[string]interface{}) (map[string]interface{}, string) {
	member := func(id string, record map[string]interface{}) map[string]interface{} {
		bundle := map[string]interface{}{
			"bundle_version": "2",
			"bundle_kind":    "evidence-bundle/v2",
			"root":           record["capsule_id"],
			"records":        []interface{}{record},
			"completeness":   map[string]interface{}{"closure_depth": 0, "records_mode": "complete", "payloads_mode": "all"},
		}
		return map[string]interface{}{
			"id": id, "observer": "obs-" + id, "outcome": "artifact",
			"request_digest": sha256Hex([]byte(labelPrefix + "same-key/request/" + id)),
			// The bundle digest: no countersignatures are carried.
			"digest": sha256Hex(jcs(bundle)),
			"bundle": bundle,
		}
	}
	observer := func(id string) map[string]interface{} {
		return map[string]interface{}{"id": "obs-" + id, "role": "responder", "custody_domain": "custody-" + id + ".example"}
	}
	members := []interface{}{member("a", a), member("b", b)}
	observers := []interface{}{observer("a"), observer("b")}

	// The digest input D (composed/v1: composed_digest): members and
	// observers reduced to their declarations, already in ascending id order.
	declared := make([]interface{}, len(members))
	for i, m := range members {
		m := m.(map[string]interface{})
		declared[i] = map[string]interface{}{"id": m["id"], "observer": m["observer"], "request_digest": m["request_digest"], "outcome": m["outcome"], "digest": m["digest"]}
	}
	digest := sha256Hex(jcs(map[string]interface{}{
		"kind": "composed/v1", "members": declared, "observers": observers,
		"joins": []interface{}{join}, "not_requested": []interface{}{},
	}))
	return map[string]interface{}{
		"observers": observers, "members": members, "joins": []interface{}{join},
		"composed_digest": digest,
	}, digest
}

func sameKeyCorpus() []byte {
	one := mldsaSigner(algMLDSA87, "same-key/one")
	other := mldsaSigner(algMLDSA87, "same-key/other")
	carried := []sameKeyMember{{"a", "carried", "reproduced"}, {"b", "carried", "reproduced"}}
	sources := []sameKeySource{{"a", "record_signature"}, {"b", "record_signature"}}
	bNone := []sameKeySource{{"a", "record_signature"}, {"b", "none"}}

	build := func(id, description string, a, b map[string]interface{}, keys []signer, join sameKeyJoinWant) sameKeyCase {
		block, digest := sameKeyBlock(a, b, map[string]interface{}{"members": []interface{}{"a", "b"}, "basis": "same_key", "state": "agree"})
		hexKeys := make([]string, len(keys))
		for i, k := range keys {
			hexKeys[i] = hex.EncodeToString(k.key())
		}
		join.Members, join.Declared = []string{"a", "b"}, "agree"
		if join.KeySources == nil {
			join.KeySources = sources
		}
		return sameKeyCase{id, description, sameKeySection, hexKeys, block,
			sameKeyExpect{digest, carried, "pass", []sameKeyJoinWant{join}, nil}}
	}
	// identified joins the two members on an identifier both root records
	// state, so redundancy can only come from who signed them.
	identified := func(id, description string, a, b map[string]interface{}, keys []signer, want sameKeyCorroborate) sameKeyCase {
		block, digest := sameKeyBlock(a, b, map[string]interface{}{
			"members": []interface{}{"a", "b"}, "basis": "pre_agreed_identifier", "state": "agree",
			"pointer": "/operator", "identifier_digest": sha256Hex([]byte("EXAMPLE-OPERATOR")),
		})
		hexKeys := make([]string, len(keys))
		for i, k := range keys {
			hexKeys[i] = hex.EncodeToString(k.key())
		}
		want.Members = []string{"a", "b"}
		return sameKeyCase{id, description, sameKeyRedundantSection, hexKeys, block,
			sameKeyExpect{digest, carried, "pass", []sameKeyJoinWant{{Members: []string{"a", "b"}, Declared: "agree", Derived: "agree", Result: "derived_matches", KeySources: []sameKeySource{}}}, []sameKeyCorroborate{want}}}
	}

	sameA, sameB := signedRecord("same-key-a", one, false), signedRecord("same-key-b", one, true)
	diffA, diffB := signedRecord("same-key-a", one, false), signedRecord("same-key-b", other, true)
	// kid in the SHA-384 form, key_id in the SHA-256 form of the same key.
	crossB := signedRecordNaming("same-key-b", one, true, thumbprint(one.key(), false))
	// Signed by one, with key_id naming other.
	misnamedB := signedRecordNaming("same-key-b", one, false, thumbprint(other.key(), false))
	cases := []sameKeyCase{
		build("same-key-sha256-sha384-agree",
			"Both root records are signed by one ML-DSA-87 key; a names it by its SHA-256 thumbprint, b by its SHA-384 thumbprint. Both signatures verify under the one candidate key, which is one public key, so the members are linked: agree.",
			sameA, sameB, []signer{one},
			sameKeyJoinWant{Derived: "agree", Result: "derived_matches"}),
		build("same-key-different-keys-unjoined",
			"Two ML-DSA-87 keys: a names its key by its SHA-256 thumbprint, b names another key by its SHA-384 thumbprint. Both signatures verify under the candidate keys, but the keys differ, so the join derives unjoined against the declared agree; each member's key is reported as its root record's key_id.",
			diffA, diffB, []signer{one, other},
			sameKeyJoinWant{Derived: "unjoined", Result: "join_state_mismatch", Keys: []sameKeyReported{
				{"a", diffA["key_id"].(string)}, {"b", diffB["key_id"].(string)},
			}}),
		build("same-key-key-id-hash-differs-from-kid",
			"b's envelope kid is the SHA-384 thumbprint of the one key and its key_id the SHA-256 thumbprint of that key. A key_id names the key in the hash its own length selects, which need not be the kid's, so b's signature verifies and the members are linked: agree.",
			sameA, crossB, []signer{one},
			sameKeyJoinWant{Derived: "agree", Result: "derived_matches"}),
		build("same-key-key-id-names-another-key",
			"b's envelope verifies under the one key, but its key_id is the thumbprint of another key, which is among the candidates. A key_id that does not name the key the envelope verifies under means b's producer signature does not verify: b has no key, never falling back to its checkpoint, and the join is not derivable.",
			sameA, misnamedB, []signer{one, other},
			sameKeyJoinWant{Result: "not_derivable", KeySources: bNone}),
		identified("one-signer-two-thumbprints-redundant",
			"Distinct observers and custody domains, linked by a pre_agreed_identifier. One ML-DSA-87 key signed both root records; a names it by its SHA-256 thumbprint, b by its SHA-384 thumbprint. The producer signatures verify under one public key, so the agreement is redundant.",
			sameA, sameB, []signer{one},
			sameKeyCorroborate{Result: "redundant", Reasons: []string{"same_key"}, Report: "redundant, not corroborating"}),
		identified("two-signers-corroborating",
			"As one-signer-two-thumbprints-redundant, but two ML-DSA-87 keys signed the root records: no redundancy rule applies, so the agreement is corroborating on declared custody.",
			diffA, diffB, []signer{one, other},
			sameKeyCorroborate{Result: "corroborating", Qualifier: "custody_declared"}),
	}
	return dumpJSON(map[string]interface{}{
		"draft": sameKeyDraft,
		"description": "Key comparison between member Bundles whose root records carry ML-DSA-87 producer signatures: same_key joins, and redundancy of a pre_agreed_identifier agreement. " +
			"keys are the candidate COSE_Key public keys (hex) the verifier is given; composed is the composed/v1 block.",
		"count": len(cases),
		"cases": cases,
	})
}
