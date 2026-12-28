// SPDX-License-Identifier: Apache-2.0

package evidencerequest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
)

// anchor_inclusion for Checkpointed Local Log material (profile §6.2.1,
// steps 1 to 14). The steps run in order and the first that yields a
// status decides.

const inclusionBaseMethod = "§6.2.1 Checkpointed Local Log procedure"

func inclusionReport(status, detail string) PropertyReport {
	return report("anchor_inclusion", status, inclusionBaseMethod, detail)
}

type malformed string

func (m malformed) Error() string { return string(m) }

// deterministicItem decodes one CBOR data item and requires it to be well
// formed and in deterministic encoding (RFC 8949 §4.2.1): re-encoding the
// decoded item must give the same octets.
func deterministicItem(octets []byte, label string) (any, error) { //nolint:antislop // an arbitrary CBOR data item; the caller checks its shape
	d, err := decodeCBORItem(octets)
	if err != nil {
		return nil, malformed(label + ": " + err.Error())
	}
	if !d.deterministic || !d.wellFormed() {
		return nil, malformed(label + " is not deterministic CBOR")
	}
	return d.value, nil
}

// peakList is a commitment at size nodes: the 32-octet peaks concatenated
// tallest first, with no framing (CLL §4.2). The size fixes their number.
func peakList(raw any, size uint64, label string) ([][]byte, error) {
	data, ok := raw.([]byte)
	if !ok {
		return nil, malformed(label + " is not a byte string")
	}
	count := 0
	if size > 0 {
		count = len(MMRPeaks(size - 1))
	}
	if len(data) != 32*count {
		return nil, malformed(fmt.Sprintf("%s is not 32 octets for each of the %d peaks of its size", label, count))
	}
	return slices.Collect(slices.Chunk(data, 32)), nil
}

func genericCBOR(octets []byte, label string) (any, error) { //nolint:antislop // an arbitrary COSE data item; the caller checks its shape
	d, err := decodeCBORGeneric(octets)
	if err != nil {
		return nil, malformed(label + ": " + err.Error())
	}
	if !d.wellFormed() {
		return nil, malformed(label + " has a duplicate map key or a value outside the data model")
	}
	return d.value, nil
}

type cllCheckpoint struct {
	protected, payload, signature []byte
	alg                           any
	kid                           any
	crit                          bool
	iss, sub                      any
	issuedAt                      string
	logSize, prevSize             uint64
	commitment, prevCommitment    [][]byte
	// consistency is the consistency_proof claim as decoded, when present.
	consistency    any
	hasConsistency bool
}

// intKey is the member of m under the integer key k, absent when m is not a
// CBOR map.
func intKey(m any, k int64) member {
	entries, _ := m.(map[any]any)
	for key, v := range entries {
		if n, ok := key.(uint64); ok && k >= 0 && n == uint64(k) {
			return member{v, true}
		}
		if n, ok := key.(int64); ok && n == k {
			return member{v, true}
		}
	}
	return member{}
}

func asUint(v any) (uint64, bool) {
	n, ok := v.(uint64)
	return n, ok && n <= MaxSafeInteger
}

// decodeCLLCheckpoint is step 7: the one fixed COSE_Sign1 form of a CLL
// checkpoint, decoded and checked.
func decodeCLLCheckpoint(octets []byte) (*cllCheckpoint, error) {
	// The checkpoint, its header and its payload are each decoded with the
	// strict decoder, as the reference decodes them, and step 7 fails when
	// any is not well formed (a duplicate key, a float, a key that is no
	// scalar, undefined, another simple value, an indefinite length). The
	// decoded values are the ones checked, so nothing a generic decoder
	// would drop (a tag, a nesting level) is lost on the way.
	outer, err := genericCBOR(octets, "checkpoint")
	if err != nil {
		return nil, err
	}
	tagged, ok := outer.(cborTag)
	if !ok || tagged.Number != 18 {
		return nil, malformed("checkpoint is not CBOR tag 18")
	}
	body, ok := tagged.Value.([]any)
	if !ok || len(body) != 4 {
		return nil, malformed("COSE_Sign1 is not a four-element array")
	}
	if u, isMap := body[1].(map[any]any); !isMap || len(u) != 0 {
		return nil, malformed("unprotected header is not empty")
	}
	if body[2] == nil {
		return nil, malformed("payload is detached")
	}
	protected, ok1 := body[0].([]byte)
	payload, ok2 := body[2].([]byte)
	signature, ok3 := body[3].([]byte)
	if !ok1 || !ok2 || !ok3 {
		return nil, malformed("COSE_Sign1 member has the wrong type")
	}
	cp := &cllCheckpoint{protected: protected, payload: payload, signature: signature}
	hdr, err := genericCBOR(protected, "checkpoint header")
	if err != nil {
		return nil, err
	}
	claims, err := genericCBOR(payload, "checkpoint payload")
	if err != nil {
		return nil, err
	}
	_, ok = hdr.(map[any]any)
	alg, kid := intKey(hdr, 1), intKey(hdr, 4)
	if !ok || !alg.present || !kid.present {
		return nil, malformed("protected header lacks alg or kid")
	}
	cwt := intKey(hdr, 15).value
	_, ok = cwt.(map[any]any)
	iss, sub := intKey(cwt, 1), intKey(cwt, 2)
	if !ok || !iss.present || !sub.present || !isText(iss.value) || !isText(sub.value) {
		return nil, malformed("protected header lacks CWT_Claims with text-string iss and sub")
	}
	cp.crit = intKey(hdr, 2).present
	cp.alg, cp.kid, cp.iss, cp.sub = alg.value, kid.value, iss.value, sub.value
	c, ok := claims.(map[any]any)
	if !ok {
		return nil, malformed("payload is not a claims map")
	}
	if c["kind"] != "cll-checkpoint" {
		return nil, malformed("kind claim is not cll-checkpoint")
	}
	logSize, ok1 := asUint(c["log_size"])
	prevSize, ok2 := asUint(c["prev_size"])
	if !ok1 || !ok2 || prevSize > logSize {
		return nil, malformed("log_size or prev_size is not a valid unsigned integer pair")
	}
	if !mmrComplete(logSize) || !mmrComplete(prevSize) {
		return nil, malformed("log_size or prev_size is not a complete MMR size")
	}
	if raw, has := c["leaf_count"]; has {
		if n, ok := asUint(raw); !ok || n != mmrLeafCount(logSize) {
			return nil, malformed("leaf_count is not the number of entries at log_size")
		}
	}
	cp.logSize, cp.prevSize = logSize, prevSize
	issued, isString := c["issued_at"].(string)
	if _, ok := parseInstant(issued); !isString || !ok {
		return nil, malformed("issued_at is not an RFC 3339 text string")
	}
	cp.issuedAt = issued
	if cp.commitment, err = peakList(c["commitment"], logSize, "commitment"); err != nil {
		return nil, err
	}
	if cp.prevCommitment, err = peakList(c["prev_commitment"], prevSize, "prev_commitment"); err != nil {
		return nil, err
	}
	cp.consistency, cp.hasConsistency = c["consistency_proof"]
	return cp, nil
}

// embeddedConsistencyFailure is why the checkpoint's own consistency_proof
// breaks CLL §4.4 steps 6 to 8 (§6.2.1 step 12), or "" when it does not.
func (cp *cllCheckpoint) embeddedConsistencyFailure() string {
	if cp.prevSize == 0 || cp.prevSize == cp.logSize {
		if cp.hasConsistency {
			return "consistency_proof is present where the log did not grow from an earlier checkpoint"
		}
		if cp.prevSize == cp.logSize && !slices.EqualFunc(cp.commitment, cp.prevCommitment, bytes.Equal) {
			return "commitment differs from prev_commitment at one size"
		}
		return ""
	}
	proof, ok := cp.consistency.([]byte)
	if !ok {
		return "consistency_proof is absent or is not a byte string"
	}
	return consistencyFailure(cp.prevCommitment, cp.commitment, proof, cp.prevSize, cp.logSize)
}

// sigStructure is the Signature1 Sig_structure with an empty external AAD
// (RFC 9052 §4.4).
func sigStructure(protected, payload []byte) []byte {
	out, _ := deterministicCBOR.Marshal([]any{"Signature1", protected, []byte{}, payload})
	return out
}

// algNames are the checkpoint signature algorithms of CLL §4.1, Table 2.
var algNames = map[int64]string{
	cosekey.AlgEdDSA: "Ed25519", cosekey.AlgEd25519: "Ed25519",
	cosekey.AlgMLDSA65: "ML-DSA-65", cosekey.AlgMLDSA87: "ML-DSA-87",
}

// signatureStatus is steps 9 and 10 for a key the policy accepts: its public
// key is resolved, and the signature verified under it (CLL §4.1).
func (cp *cllCheckpoint) signatureStatus(alg int64, kid []byte, listed LogKey) (status, detail string) {
	key := TrustedKey{PublicKey: kid}
	if alg == cosekey.AlgMLDSA65 || alg == cosekey.AlgMLDSA87 {
		if listed.PublicKey == "" {
			return StatusInconclusive, "step 9: the trust policy gives no public key for this ML-DSA key identifier"
		}
		if key.PublicKey, _ = hex.DecodeString(listed.PublicKey); listed.Alg != alg {
			key.PublicKey = nil
		}
	} else if listed.PublicKey != "" {
		key.PublicKey, _ = hex.DecodeString(listed.PublicKey)
	}
	if id := key.keyID(alg); id == nil || !bytes.Equal(id, kid) {
		return StatusFail, "step 10: kid is not the identifier under alg of the key the trust policy gives"
	}
	if !key.verify(alg, sigStructure(cp.protected, cp.payload), cp.signature) {
		return StatusFail, "step 10: the checkpoint's COSE_Sign1 signature does not verify"
	}
	return StatusPass, ""
}

// checkAnchorInclusion runs §6.2.1 steps 1 to 14 for one envelope, with the
// readings of §6.2.3 when its derivation is record_payload/1. heldHeader is
// the record's header, when the requester holds it independently.
func checkAnchorInclusion(env replyMembers, material [][]byte, prerequisites map[string]string, trust TrustPolicy, kindsImplemented []string, heldHeader *recordHeader) PropertyReport {
	subject, isMap := env.subject.value.(map[string]any)
	_, hasRecord := subject["record"]
	payload := env.derivation.value == DerivationRecordPayload
	otherDerivation := env.derivation.present && !payload
	// Step 1. Only the record subject, with no derivation or under
	// record_payload/1, has a method in this revision (P-13).
	if !isMap || len(subject) != 1 || !hasRecord || otherDerivation {
		why := "the subject is not the record form"
		if otherDerivation {
			why = "the derivation has no method here"
		}
		return inclusionReport(StatusNotChecked, "step 1: "+why+"; no kind in this revision defines one (P-13)")
	}
	// Step 2.
	rawVerification, has := env.verification.value, env.verification.present
	verification, isList := rawVerification.([]any)
	if !has || rawVerification == nil || (isList && len(verification) == 0) {
		return inclusionReport(StatusNotPresent, "step 2: the envelope carries no verification material")
	}
	if !isList {
		return inclusionReport(StatusNotChecked, "step 3: verification is not an array of entries")
	}
	// Step 3.
	allowed, needed := CLLKinds, CLLKinds
	if payload {
		allowed, needed = MaterialKinds, []string{KindCLLCheckpoint, KindCLLInclusionProof, KindRecordPreimage}
	}
	raw := make([]any, len(verification))
	digests := make([]any, len(verification))
	for i, e := range verification {
		if m, ok := e.(map[string]any); ok {
			raw[i], digests[i] = m["kind"], m["digest"]
		}
	}
	kinds := make([]string, len(raw))
	for i, k := range raw {
		s, ok := k.(string)
		if !ok || !slices.Contains(allowed, s) || !slices.Contains(kindsImplemented, s) {
			return inclusionReport(StatusNotChecked, fmt.Sprintf("step 3: kind %s is not implemented (§6.2)", pyRepr(k)))
		}
		kinds[i] = s
	}
	count := func(kind string) int {
		n := 0
		for _, k := range kinds {
			if k == kind {
				n++
			}
		}
		return n
	}
	for _, k := range allowed {
		if count(k) > 1 {
			return inclusionReport(StatusFail, "step 3: kind "+k+" appears more than once")
		}
	}
	for _, need := range needed {
		if count(need) == 0 {
			return inclusionReport(StatusNotPresent, "step 3: no "+need+" entry")
		}
	}
	// Step 4. Material not bound to a verified envelope is never checked.
	var unverified []string
	for _, p := range []string{"envelope_signature", "artifact_digest", "verification_binding"} {
		if prerequisites[p] != StatusPass {
			unverified = append(unverified, p)
		}
	}
	if len(unverified) > 0 || material == nil || len(material) != len(verification) {
		named := strings.Join(unverified, ", ")
		if named == "" {
			named = "verification_binding"
		}
		return inclusionReport(StatusNotChecked, "step 4: "+named+" is not PASS")
	}
	items := map[string][]byte{}
	var checkpointDigest any
	for i, k := range kinds {
		items[k] = material[i]
		if k == KindCLLCheckpoint {
			checkpointDigest = digests[i]
		}
	}
	// Step 5.
	record, artifactDigest := subject["record"], env.artifactDigest.value
	if payload {
		if Digest(items[KindRecordPreimage]) != record {
			return inclusionReport(StatusFail, "step 5: the record-preimage is not the subject record (§6.2.3)")
		}
	} else if !strictEqual(record, artifactDigest) {
		return inclusionReport(StatusNotChecked, "step 5: subject.record is not the artifact digest; outside the scope of the cll-* kinds (P-31)")
	}
	// Step 6.
	anchor, _ := env.anchor.value.(map[string]any)
	if !strictEqual(checkpointDigest, anchor["digest"]) {
		return inclusionReport(StatusFail, "step 6: the cll-checkpoint entry's digest is not anchor.digest")
	}
	// Step 7.
	cp, err := decodeCLLCheckpoint(items[KindCLLCheckpoint])
	if err != nil {
		return inclusionReport(StatusFail, "step 7: "+err.Error())
	}
	// Step 8.
	alg, ok := cp.alg.(int64)
	if _, known := algNames[alg]; !ok || !known || cp.crit {
		return inclusionReport(StatusNotChecked, "step 8: only the four algorithms of CLL §4.1 with no crit are checked")
	}
	// Step 9. The log key, as of the checkpoint's own issued_at.
	kid, ok := cp.kid.([]byte)
	if !ok || len(kid) != sha256.Size {
		return inclusionReport(StatusFail, "step 9: kid is not a 32-octet key identifier")
	}
	kidHex := hex.EncodeToString(kid)
	switch trust.acceptsLogKey(cp.iss, cp.sub, kidHex, cp.issuedAt) {
	case StatusFail:
		return inclusionReport(StatusFail, fmt.Sprintf("step 9: the trust policy does not accept this key for (iss %s, sub %s) as of the checkpoint's issued_at", pyRepr(cp.iss), pyRepr(cp.sub)))
	case StatusInconclusive:
		return inclusionReport(StatusInconclusive, "step 9: the trust policy cannot resolve the log key's status")
	}
	// Step 10.
	listed, _ := trust.logKey(cp.iss, cp.sub, kidHex)
	if status, detail := cp.signatureStatus(alg, kid, listed); status != StatusPass {
		return inclusionReport(status, detail)
	}
	// Step 11.
	if fresh, ok := anchor["freshness"]; ok {
		if n, isUint := uintMember(fresh); isUint {
			if n != cp.logSize {
				return inclusionReport(StatusFail, "step 11: anchor.freshness is not the checkpoint's log_size")
			}
		} else {
			at, _ := parseInstant(cp.issuedAt)
			if fresh != ProfileTime(at) {
				return inclusionReport(StatusFail, "step 11: anchor.freshness is not the checkpoint's issued_at")
			}
		}
	}
	// Step 12.
	if failure := cp.embeddedConsistencyFailure(); failure != "" {
		return inclusionReport(StatusFail, "step 12: "+failure)
	}
	// Step 13.
	if !isDigestValue(record) {
		return inclusionReport(StatusFail, "step 13: subject.record is not a digest")
	}
	digest, _ := record.(string)
	entry, _ := hex.DecodeString(digest)
	if failure := inclusionFailure(cp.commitment, entry, items[KindCLLInclusionProof], cp.logSize); failure != "" {
		return inclusionReport(StatusFail, "step 13: "+failure)
	}
	method := "CLL-04 checkpoint (" + algNames[alg] + ") + MMR-01 inclusion"
	if payload {
		if failure := payloadFailure(items[KindRecordPreimage], items[KindRecordHeader], artifactDigest, heldHeader); failure != "" {
			return inclusionReport(StatusFail, DerivationRecordPayload+": "+failure)
		}
		method += " + " + DerivationRecordPayload
	}
	// Step 14.
	return report("anchor_inclusion", StatusPass, method, "steps 1 to 14")
}

// inclusionFailure is why cll-inclusion-proof octets do not prove entry a
// leaf below logSize whose path reaches one of peaks (§6.2.1 step 13), or ""
// when they do. The proof is checked as the strict decoder read it, so nothing a
// generic decoder would strip (a tag) passes unseen.
func inclusionFailure(peaks [][]byte, entry, octets []byte, logSize uint64) string {
	proof, err := deterministicItem(octets, "inclusion proof")
	if err != nil {
		return err.Error()
	}
	pair, ok := proof.([]any)
	if !ok || len(pair) != 2 {
		return "inclusion proof is not [index, [32-octet byte strings]]"
	}
	index, isIndex := pair[0].(uint64)
	path, isPath := byteStrings32(pair[1])
	if !isIndex || !isPath {
		return "inclusion proof is not [index, [32-octet byte strings]]"
	}
	if MMRIndexHeight(index) != 0 {
		return "index is not a leaf"
	}
	if index >= logSize {
		return "index is not below log_size"
	}
	if !pathFits(index, len(path)) {
		return "the inclusion path is longer than any MMR can have"
	}
	root := MMRIncludedRoot(index, CLLLeafValue(index, entry), path)
	for _, peak := range peaks {
		if bytes.Equal(peak, root) {
			return ""
		}
	}
	return "the inclusion path reaches no peak of commitment"
}

// consistencyFailure is why MMR consistency proof octets do not prove the
// commitment newPeaks at newSize extends oldPeaks at oldSize (§6.2.1 step 12;
// MMR §8.1, §8.1.1), or "" when they do, checked as the strict decoder read
// them.
func consistencyFailure(oldPeaks, newPeaks [][]byte, octets []byte, oldSize, newSize uint64) string {
	decoded, err := deterministicItem(octets, "consistency proof")
	if err != nil {
		return err.Error()
	}
	parts, ok := decoded.([]any)
	if !ok || len(parts) != 4 {
		return "consistency proof is not a four-element array"
	}
	size1, ok1 := parts[0].(uint64)
	size2, ok2 := parts[1].(uint64)
	rawPaths, ok3 := parts[2].([]any)
	right, ok4 := byteStrings32(parts[3])
	if !ok1 || !ok2 || !ok3 || !ok4 || size1 < 1 || len(rawPaths) > maxProofNodes {
		return "consistency proof is malformed"
	}
	paths := make([][][]byte, len(rawPaths))
	for i, raw := range rawPaths {
		if paths[i], ok = byteStrings32(raw); !ok {
			return "consistency proof is malformed"
		}
	}
	if size1 != oldSize || size2 != newSize {
		return "the proof's tree sizes are not prev_size and log_size"
	}
	roots, err := MMRConsistentRoots(size1, size2, oldPeaks, paths)
	if err != nil {
		return err.Error()
	}
	if len(right) != len(MMRPeaks(size2-1))-len(roots) {
		return "right-peaks count does not complete the peaks of tree-size-2"
	}
	all := append(append([][]byte{}, roots...), right...)
	if len(all) != len(newPeaks) {
		return "roots and right-peaks are not the peak list of commitment"
	}
	for i := range all {
		if !bytes.Equal(all[i], newPeaks[i]) {
			return "roots and right-peaks are not the peak list of commitment"
		}
	}
	return ""
}

// pyRepr writes a value as the reference verifier's details do.
func pyRepr(v any) string {
	switch x := v.(type) { //nolint:antislop // prints an arbitrary received value as the reference does
	case nil:
		return "None"
	case string:
		return "'" + x + "'"
	}
	return fmt.Sprint(v)
}
