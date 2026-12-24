// SPDX-License-Identifier: Apache-2.0

package evidencerequest

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"slices"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/action-state-group/agent-action-capsule/go/internal/ed25519strict"
)

// DerivationHistoryCard2 is the bounded history card of ER -03 §8.1.2.
const DerivationHistoryCard2 = "history_card/2"

// MaxHistoryWindow is the largest window a history_card/2 may state (ER -03
// §8.1.2).
const MaxHistoryWindow = 64

// History card findings, in the order CheckHistoryCard2 checks them. The
// names are those of vectors/evidence-request/history-card-2.json.
const (
	FindingCardMalformed      = "card_malformed"
	FindingWindowOutOfRange   = "window_out_of_range"
	FindingPositionsOrder     = "positions_not_increasing_from_zero"
	FindingPositionMissing    = "position_missing"
	FindingPositionUnexpected = "position_unexpected"
	FindingCheckpointInvalid  = "checkpoint_invalid"
	FindingNotFirstCheckpoint = "first_checkpoint_has_predecessor"
	FindingCheckpointShrinks  = "checkpoint_shrinks"
	FindingNotSuccessor       = "checkpoint_not_successor"
	FindingProofInvalid       = "proof_invalid"
	FindingReceiptInvalid     = "receipt_invalid"
	FindingAnchorMismatch     = "anchor_mismatch"
)

// HistoryCardFindings lists the findings in check order.
var HistoryCardFindings = []string{
	FindingCardMalformed, FindingWindowOutOfRange, FindingPositionsOrder, FindingPositionMissing,
	FindingPositionUnexpected, FindingCheckpointInvalid, FindingNotFirstCheckpoint, FindingCheckpointShrinks, FindingNotSuccessor,
	FindingProofInvalid, FindingReceiptInvalid, FindingAnchorMismatch,
}

// HistoryPositions is P(n, W) of ER -03 §8.1.2: 0, n - 2^k for every
// 2^k <= n, and max(0, n - W + 1) through n, ascending, each once.
func HistoryPositions(n, window uint64) []uint64 {
	set := map[uint64]bool{0: true}
	for step := uint64(1); step <= n && step != 0; step <<= 1 {
		set[n-step] = true
	}
	start := uint64(0)
	if window <= n {
		start = n - window + 1
	}
	for p := start; p <= n; p++ {
		set[p] = true
		if p == n {
			break
		}
	}
	out := make([]uint64, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

type cardEntry struct {
	position   uint64
	checkpoint []byte
	receipts   []any
	proof      []byte
	hasProof   bool
}

func lowerHex(v any) ([]byte, bool) {
	s, ok := v.(string)
	if !ok || len(s)%2 != 0 {
		return nil, false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return nil, false
		}
	}
	b, err := hex.DecodeString(s)
	return b, err == nil
}

// readCard is the card's window and entries, and false when the card or an
// entry is not the maps and types of ER -03 §8.1.2. Members a profile adds
// are ignored.
func readCard(card any) (uint64, []cardEntry, bool) {
	m, ok := card.(map[string]any)
	if !ok {
		return 0, nil, false
	}
	window, ok := UintValue(m["window"])
	history, isList := m["history"].([]any)
	if !ok || !isList {
		return 0, nil, false
	}
	entries := make([]cardEntry, 0, len(history))
	for _, raw := range history {
		e, ok := raw.(map[string]any)
		if !ok {
			return 0, nil, false
		}
		for _, member := range []string{"position", "checkpoint", "receipts", "consistency_from_previous"} {
			if _, present := e[member]; !present {
				return 0, nil, false
			}
		}
		var entry cardEntry
		var okPosition, okCheckpoint, okReceipts bool
		entry.position, okPosition = UintValue(e["position"])
		entry.checkpoint, okCheckpoint = lowerHex(e["checkpoint"])
		entry.receipts, okReceipts = e["receipts"].([]any)
		if !okPosition || !okCheckpoint || !okReceipts {
			return 0, nil, false
		}
		if e["consistency_from_previous"] != nil {
			proof, ok := lowerHex(e["consistency_from_previous"])
			if !ok {
				return 0, nil, false
			}
			entry.proof, entry.hasProof = proof, true
		}
		entries = append(entries, entry)
	}
	return window, entries, true
}

// receiptCovers is whether r is a {checkpoint, witness, sig} receipt over
// SHA-256 of checkpoint, signed by witness over UTF-8 of JCS of
// {checkpoint, witness}: the form history-card-2.json fixes.
func receiptCovers(r any, checkpoint []byte) bool {
	m, ok := r.(map[string]any)
	if !ok || len(m) != 3 {
		return false
	}
	covered, ok1 := m["checkpoint"].(string)
	key, ok2 := lowerHex(m["witness"])
	sig, ok3 := lowerHex(m["sig"])
	if !ok1 || !ok2 || !ok3 || covered != Digest(checkpoint) || len(key) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	body, err := EncodeJCS(map[string]any{"checkpoint": covered, "witness": m["witness"]})
	return err == nil && ed25519strict.Verify(key, body, sig)
}

// CheckHistoryCard2 checks card, the decoded result map of a history_card/2
// in Checkpointed Local Log form (profile §6.2.1: hex cll-checkpoint
// statements and MMR consistency proof octets), against anchor, SHA-256 of
// the octets of the checkpoint the response resolved, and the log keys the
// requester accepts for the stream (lowercase hex). It returns "" when every
// check of ER -03 §8.1.2 "Verifying" passes, else the first finding:
// card_malformed, then checks 1 to 7 in order.
//
// A checkpoint verifies here only as EdDSA (-8) under its own kid, a
// 32-octet Ed25519 key listed in logKeys. For Ed25519 (-19), ML-DSA-65 (-49)
// and ML-DSA-87 (-50) checkpoints use CheckHistoryCard2WithKeys. A checkpoint
// whose CWT iss or sub is not a text string is checkpoint_invalid.
func CheckHistoryCard2(card any, anchor string, logKeys []string) string {
	return checkHistoryCard2(card, anchor, func(octets []byte) *cllCheckpoint {
		cp, err := DecodeCLLCheckpoint(octets)
		if err != nil {
			return nil
		}
		// iss and sub are CWT StringOrURI claims (RFC 8392), text strings.
		_, issText := cp.Iss.(string)
		_, subText := cp.Sub.(string)
		if !issText || !subText || !slices.Contains(logKeys, hex.EncodeToString(cp.Key)) || cp.VerifySignature() != nil {
			return nil
		}
		return cp.cp
	})
}

// TrustedKey is a checkpoint key the requester trusts for one log: the log's
// identifier, the CWT iss its checkpoints carry, and the raw public key, whose
// length fixes its algorithm: 32 octets Ed25519 (-8 or -19), 1952 ML-DSA-65
// (-49) and 2592 ML-DSA-87 (-50).
type TrustedKey struct {
	LogID     string
	PublicKey []byte
}

// keyID is the kid the key carries under alg: the raw key for Ed25519, the
// RFC 9679 SHA-256 COSE Key Thumbprint for ML-DSA. It is nil when alg is not
// one this key signs with.
func (k TrustedKey) keyID(alg int64) []byte {
	key, ok := k.coseKey(alg)
	if !ok {
		return nil
	}
	if key.Kty == cosekey.KtyOKP {
		return k.PublicKey
	}
	return cosekey.Thumbprint(key, crypto.SHA256)
}

// coseKey is the key as the algorithm alg reads it, false when its length
// does not fit alg.
func (k TrustedKey) coseKey(alg int64) (cosekey.Key, bool) {
	switch {
	case len(k.PublicKey) == ed25519.PublicKeySize && (alg == cosekey.AlgEdDSA || alg == cosekey.AlgEd25519):
		return cosekey.Key{Kty: cosekey.KtyOKP, Crv: cosekey.CrvEd25519, Pub: k.PublicKey}, true
	case len(k.PublicKey) == cosekey.PublicKeySize(cosekey.AlgMLDSA65) && alg == cosekey.AlgMLDSA65,
		len(k.PublicKey) == cosekey.PublicKeySize(cosekey.AlgMLDSA87) && alg == cosekey.AlgMLDSA87:
		return cosekey.Key{Kty: cosekey.KtyAKP, Alg: alg, Pub: k.PublicKey}, true
	}
	return cosekey.Key{}, false
}

// verify is whether signature over message verifies under the key with alg:
// Ed25519 strictly, ML-DSA with the empty context.
func (k TrustedKey) verify(alg int64, message, signature []byte) bool {
	key, ok := k.coseKey(alg)
	if !ok {
		return false
	}
	if key.Kty == cosekey.KtyOKP {
		return len(signature) == ed25519.SignatureSize && ed25519strict.Verify(key.Pub, message, signature)
	}
	return cosekey.Verify(key, alg, message, signature)
}

// CheckHistoryCard2WithKeys is CheckHistoryCard2 under checkpoint keys the
// requester trusts, each for one log: Ed25519 (-8, -19), ML-DSA-65 (-49) or
// ML-DSA-87 (-50). A checkpoint verifies only under a key whose LogID is the
// checkpoint's CWT iss, whose identifier under the checkpoint's alg is its
// kid (the raw key for Ed25519, the RFC 9679 SHA-256 COSE Key Thumbprint for
// ML-DSA) and whose signature over the COSE Sig_structure holds. A checkpoint
// with crit, of any other algorithm, with a non-text iss or sub, or under no
// such key is checkpoint_invalid. Give only the keys accepted for the card's
// stream (ER -03 §8.1.2 check 4); no key trusts nothing.
//
// The checkpoint has the profile's CLL -04 claim form (interop profile v3
// §6.2.1), and its own consistency_proof must hold (step 12).
func CheckHistoryCard2WithKeys(card any, anchor string, keys []TrustedKey) string {
	return checkHistoryCard2(card, anchor, func(octets []byte) *cllCheckpoint {
		cp, err := decodeCLLCheckpoint(octets)
		if err != nil || cp.crit {
			return nil
		}
		alg, ok := cp.alg.(int64)
		kid, isKid := cp.kid.([]byte)
		_, issText := cp.iss.(string)
		_, subText := cp.sub.(string)
		if !ok || !isKid || !issText || !subText {
			return nil
		}
		toBeSigned := sigStructure(cp.protected, cp.payload)
		for _, key := range keys {
			id := key.keyID(alg)
			if id != nil && key.LogID == cp.iss && bytes.Equal(id, kid) && key.verify(alg, toBeSigned, cp.signature) {
				return cp
			}
		}
		return nil
	})
}

// succeeds is whether cur may be listed after earlier (ER -05 §8.1.2 check 4):
// it is none of those signed checkpoints again (the same protected header and
// payload octets), and one with the log size of the checkpoint before it
// names that size and commitment as its predecessor.
func succeeds(earlier []*cllCheckpoint, cur *cllCheckpoint) bool {
	if len(earlier) == 0 {
		return true
	}
	if slices.ContainsFunc(earlier, func(cp *cllCheckpoint) bool {
		return bytes.Equal(cp.protected, cur.protected) && bytes.Equal(cp.payload, cur.payload)
	}) {
		return false
	}
	prev := earlier[len(earlier)-1]
	return cur.logSize != prev.logSize || (cur.prevSize == prev.logSize &&
		slices.EqualFunc(cur.prevCommitment, prev.commitment, bytes.Equal))
}

// checkHistoryCard2 is the checks of ER -03 §8.1.2 "Verifying", with
// verified returning the decoded checkpoint when its form is read and its
// signature accepted, else nil.
func checkHistoryCard2(card any, anchor string, verified func(octets []byte) *cllCheckpoint) string {
	window, entries, ok := readCard(card)
	if !ok {
		return FindingCardMalformed
	}
	if window < 1 || window > MaxHistoryWindow {
		return FindingWindowOutOfRange
	}
	if len(entries) == 0 || entries[0].position != 0 {
		return FindingPositionsOrder
	}
	listed := make([]uint64, len(entries))
	for i, e := range entries {
		if i > 0 && e.position <= entries[i-1].position {
			return FindingPositionsOrder
		}
		listed[i] = e.position
	}
	expected := HistoryPositions(listed[len(listed)-1], window)
	for _, p := range expected {
		if !slices.Contains(listed, p) {
			return FindingPositionMissing
		}
	}
	if len(listed) != len(expected) {
		return FindingPositionUnexpected
	}

	checkpoints := make([]*cllCheckpoint, len(entries))
	for i, e := range entries {
		cp := verified(e.checkpoint)
		if cp == nil || cp.embeddedConsistencyFailure() != "" {
			return FindingCheckpointInvalid
		}
		if i == 0 && cp.prevSize != 0 {
			return FindingNotFirstCheckpoint
		}
		if i > 0 && cp.logSize < checkpoints[i-1].logSize {
			return FindingCheckpointShrinks
		}
		if !succeeds(checkpoints[:i], cp) {
			return FindingNotSuccessor
		}
		checkpoints[i] = cp
	}

	for i, e := range entries {
		if i == 0 {
			if e.hasProof {
				return FindingProofInvalid
			}
			continue
		}
		prev, cur := checkpoints[i-1], checkpoints[i]
		if !e.hasProof || !proofSpans(e.proof, prev.logSize, cur.logSize) ||
			VerifyCLLConsistency(prev.commitment, cur.commitment, e.proof) != nil {
			return FindingProofInvalid
		}
	}

	for _, e := range entries {
		for _, r := range e.receipts {
			if !receiptCovers(r, e.checkpoint) {
				return FindingReceiptInvalid
			}
		}
	}

	last := sha256.Sum256(entries[len(entries)-1].checkpoint)
	if hex.EncodeToString(last[:]) != anchor {
		return FindingAnchorMismatch
	}
	return ""
}

// proofSpans is whether MMR consistency proof octets are a four-element
// array whose tree sizes are the two checkpoints' log sizes, so the proof
// checked is the one for this pair.
func proofSpans(octets []byte, from, to uint64) bool {
	v, err := DecodeCBOR(octets)
	parts, ok := v.([]any)
	if err != nil || !ok || len(parts) != 4 {
		return false
	}
	a, ok1 := UintValue(parts[0])
	b, ok2 := UintValue(parts[1])
	return ok1 && ok2 && a == from && b == to
}
