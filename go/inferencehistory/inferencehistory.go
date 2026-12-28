// SPDX-License-Identifier: Apache-2.0

// Package inferencehistory evaluates a History under the Inference-Service
// History Profile v0 (the company copy of inference-service-history-profile-v0.md,
// inference-service-history/0 and /1, cited as ISH), at its Standard and Detailed
// levels: the acceptance of an answer under the Minimum Evidence
// Interoperability Profile (ISH §8.1), the History properties (ISH §8.3),
// the coverage report (ISH §4.2), what a verifier shows of witness
// receipts (ISH §5.2) and of exchanges (ISH §7.2), and period_fixed
// (ISH §6.3). artifact_form, units, labels, period_alignment and
// period_floor cover the verdict counts (ISH §4.3, §5.3) as well as the
// period counts.
//
// Each request and reply is verified by evidencerequest.Verifier, under
// whichever interop profile the verifier's contract and policy name. The
// company-held vectors inference-service-history-v0 and
// inference-service-history-v0-interop-v1 are the package's tests.
package inferencehistory

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"regexp"
	"slices"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/action-state-group/agent-action-capsule/go/internal/ed25519strict"
)

// Profile is the History profile's frozen revision, the `profile` member of
// a definition (ISH §4.1).
const Profile = "inference-service-history/0"

// Profile1 is the revision that also withholds a total that pins two or more
// cells withheld under the floor (ISH §6.2 item 5, SH-8). A definition names
// Profile, Profile1 or Profile2, and period_floor checks the rule of the one
// it names.
const Profile1 = "inference-service-history/1"

// Profile2 is the revision that also withholds a total beside one cell
// withheld under the floor and its complementary partner where the bounds on
// the two leave one value (ISH §6.2 item 6, SH-8).
const Profile2 = "inference-service-history/2"

// Profile3 is /2 with the artifact member witness_named (ISH §8.2), the
// node's signed statement of whether its witness configuration named a
// witness, a definition reads that ends with WitnessRead (§4.1), and the
// witness receipts a reply carries beside the envelope (§5.2). Every rule of
// Profile2 applies to it.
const Profile3 = "inference-service-history/3"

// Profile4 is /3 with the optional counts member receipt_audit_counts and the
// unit receipt_audits (ISH §4.3, §5.4). Every rule of Profile3 applies to it.
const Profile4 = "inference-service-history/4"

// WitnessRead is the last entry of a Profile3 definition's reads, what
// witness_named reads (ISH §4.1).
const WitnessRead = "node: witness configuration when each checkpoint was cut"

// The wording pack keys of the line a History that carries no witness receipt
// is shown under (ISH §5.2, §8.5 item 3).
const (
	NoWitness      = "card.no_witness"
	WitnessPending = "card.witness_pending"
)

// revision is the number of the profile revision a definition names: 0 to 4.
func revision(d any) int {
	switch get(d, "profile") {
	case Profile4:
		return 4
	case Profile3:
		return 3
	case Profile1:
		return 1
	case Profile2:
		return 2
	}
	return 0
}

// The History levels (ISH §3).
const (
	Standard = "standard"
	Detailed = "detailed"
)

// The labels of ISH §7.1, weakest first.
const (
	SelfReported  = "self_reported"
	PeerConfirmed = "peer_confirmed"
	Corroborated  = "corroborated"
)

// maxLengthS keeps a period length within time.Duration.
const maxLengthS = uint64(1<<63-1) / uint64(time.Second)

const (
	peerShown  = "peer-confirmed; not corroborating (independence not established)"
	relativeTo = "the node's stream at the anchor, under all_records; completeness not established: " +
		"counts not checked against records"
)

var (
	common = []string{"profile", "name", "kind", "level", "embeds", "subjects", "members", "reads", "excludes",
		"coverage_declaration", "spec"}
	policyMembers = []string{"epoch", "floor", "length_s", "min_length_s", "suppression"}
	// artifactFixed are the Artifact members every level carries (ISH §8.2).
	artifactFixed = []string{"anchor", "declared", "derivation", "evidence_stream", "history_card",
		"history_card_digest", "subject"}
	units = []string{"exchanges_served", "exchanges_requested", "exchanges_unattributed", "checkpoints",
		"witness_receipts", "referee_verdicts", "receipt_audits", "records"}
	rank     = map[string]int{SelfReported: 0, PeerConfirmed: 1, Corroborated: 2}
	roleUnit = map[string]string{"served": "exchanges_served", "requested": "exchanges_requested"}
	mustPass = []string{"profile_version", "envelope_signature", "responder_trust", "issued_at_form",
		"request_binding", "subject_binding", "artifact_digest", "anchor_match"}
	namePattern = regexp.MustCompile(`^[a-z0-9_]+/[0-9]+$`)
)

// Pins are the relying party's service-history keys, which the interop
// profile's trust policy does not name (ISH §9): the log keys that sign a
// card's checkpoints, the witness keys whose receipts are counted, and the
// peer keys whose halves confirm an exchange. Each is a lowercase hex
// Ed25519 public key.
type Pins struct {
	LogKeys     []string
	WitnessKeys []string
	PeerKeys    []string
}

// Exchange is one request and the reply to it, as the octets carried.
type Exchange struct {
	Request evidencerequest.Message
	Reply   evidencerequest.Message
	// WitnessReceipts are the witness receipts the reply carries beside the
	// envelope, in the card's receipt shape (decoded JSON objects). They are
	// outside the signed envelope and are read only under Profile3 and
	// Profile4 (ISH §5.2).
	WitnessReceipts []any
}

// ExchangeResult is the verifier's result for one exchange as ISH §8.1
// reads it. Subject and Accepted are set only for an envelope; Reason only
// for a refusal.
type ExchangeResult struct {
	Reply    *evidencerequest.ReplyResult
	Subject  any
	Reason   any
	Accepted bool

	env map[string]any
}

// WitnessShown is what a verifier shows of witness receipts (ISH §5.2).
type WitnessShown struct {
	Checkpoints        int
	ReceiptsCounted    int
	ReceiptsNotCounted []NotCounted
	// Revision is the profile revision the definition names (0 to 4). The
	// two members below are set only from Profile3.
	Revision int
	// WitnessNamed is the artifact's witness_named as carried (nil when
	// absent, not a bool when malformed, which artifact_form fails).
	WitnessNamed any
	// NoReceipt is the wording pack key of the line shown where the History
	// carries no receipt, WitnessPending or NoWitness, and empty where it
	// carries one (ISH §5.2, §8.5 item 3).
	NoReceipt string
}

// NotCounted is one receipt left out of the count, with the checkpoint's
// position in the card, nil for a receipt that covers no checkpoint of it.
type NotCounted struct {
	Checkpoint *int
	Reason     string
}

// Coverage is the coverage report (ISH §4.2).
type Coverage struct {
	DeclaredKind string
	Properties   map[string]string
	RelativeTo   string
}

// ExchangeShown is what a verifier shows of one Detailed exchange (ISH
// §7.2): the label the node claimed, the label the evidence supports and
// how it is shown. IssuerIndependence is empty when the evidence names
// none.
type ExchangeShown struct {
	ClientNonce        any
	Claimed            any
	Derived            string
	ShownAs            string
	IssuerIndependence string
}

// Result is one History evaluated: the exchange, the History properties,
// the coverage report, what is shown, and whether the History is accepted.
// Exchanges is set only at the Detailed level.
type Result struct {
	Exchange   ExchangeResult
	Properties map[string]string
	Coverage   Coverage
	Witness    WitnessShown
	Exchanges  []ExchangeShown
	Accepted   bool
}

// PairResult is two or more Histories of one node compared (ISH §6.3).
type PairResult struct {
	Exchanges   []ExchangeResult
	PeriodFixed string
	Accepted    bool
}

// ExchangeOf verifies one request and reply with v and reads the result as
// ISH §8.1 does. requirements are the contract requirements evaluated
// (nil: every one).
func ExchangeOf(v *evidencerequest.Verifier, x Exchange, requirements []string) (ExchangeResult, error) {
	verified, err := v.Verify([]evidencerequest.Exchange{{Request: x.Request, Replies: []evidencerequest.Message{x.Reply}}},
		evidencerequest.VerifyOptions{Requirements: requirements})
	if err != nil {
		return ExchangeResult{}, err
	}
	if len(verified.Exchanges) != 1 || len(verified.Exchanges[0].Replies) != 1 {
		return ExchangeResult{}, errors.New("inferencehistory: the verifier returned no result for the exchange")
	}
	r := verified.Exchanges[0].Replies[0]
	out := ExchangeResult{Reply: r}
	switch r.MessageType {
	case "refusal":
		out.Reason = r.Reason
	case "envelope":
		out.Subject = r.Envelope["subject"]
		out.Accepted = acceptedEnvelope(r)
		out.env = withArtifact(r)
	}
	return out, nil
}

// acceptedEnvelope is ISH §8.1: the required envelope properties PASS,
// anchor_inclusion NOT_CHECKED, and no verification member.
func acceptedEnvelope(r *evidencerequest.ReplyResult) bool {
	for _, p := range mustPass {
		if r.Status(p) != evidencerequest.StatusPass {
			return false
		}
	}
	_, hasVerification := r.Envelope["verification"]
	return r.Status("anchor_inclusion") == evidencerequest.StatusNotChecked && !hasVerification
}

// withArtifact is the envelope with its Artifact decoded as the member
// "artifact"; the member is absent when the Artifact is not UTF-8 of JCS of
// one JSON value (ISH §8.2).
func withArtifact(r *evidencerequest.ReplyResult) map[string]any {
	env := map[string]any{}
	for k, v := range r.Envelope {
		env[k] = v
	}
	if a := artifactValue(r.Artifact); a != nil {
		env["artifact"] = a
	}
	return env
}

// artifactValue reads an Artifact: nil unless the octets are exactly the JCS
// of one JSON value, so a duplicate member, trailing data or any other
// encoding cannot carry bytes that artifact_form never reads.
func artifactValue(octets []byte) any {
	if octets == nil {
		return nil
	}
	v, err := evidencerequest.DecodeJSON(octets)
	if err != nil {
		return nil
	}
	again, err := evidencerequest.EncodeJCS(v)
	if err != nil || !bytes.Equal(again, octets) {
		return nil
	}
	return v
}

// Evaluate verifies the exchange with v and checks the History properties
// (ISH §8.3) of its answer against definition, the definition the
// recipient holds, with pins. A reply that is no envelope is not accepted
// and carries no properties.
func Evaluate(v *evidencerequest.Verifier, pins Pins, definition any, x Exchange, requirements []string) (Result, error) {
	ex, err := ExchangeOf(v, x, requirements)
	if err != nil {
		return Result{}, err
	}
	out := Result{Exchange: ex}
	if ex.env == nil || ex.Reply.MessageType != "envelope" {
		return out, nil
	}
	d := jsonModel(definition)
	out.Properties = historyProperties(pins, d, ex.env)
	out.Coverage = coverageReport(d, ex.env)
	// jsonModel keeps a []any a []any, a nil one included.
	out.Witness = witnessShown(pins, d, ex.env, jsonModel(x.WitnessReceipts).([]any))
	if str(get(d, "level")) == Detailed {
		out.Exchanges = exchangesShown(pins, ex.env)
	}
	out.Accepted = ex.Accepted
	for _, s := range out.Properties {
		out.Accepted = out.Accepted && s == evidencerequest.StatusPass
	}
	for _, s := range out.Coverage.Properties {
		out.Accepted = out.Accepted && s != evidencerequest.StatusFail
	}
	return out, nil
}

// EvaluatePair evaluates each History, whose definitions are definitions
// in order, and checks period_fixed across them (ISH §6.3). It is
// accepted when every exchange is, every History's properties PASS and
// period_fixed does.
func EvaluatePair(v *evidencerequest.Verifier, pins Pins, definitions []any, exchanges []Exchange, requirements []string) (PairResult, error) {
	if len(definitions) != len(exchanges) {
		return PairResult{}, errors.New("inferencehistory: a definition for each exchange")
	}
	var out PairResult
	var envs []map[string]any
	var revisions []int
	out.Accepted = true
	for i, x := range exchanges {
		ex, err := ExchangeOf(v, x, requirements)
		if err != nil {
			return PairResult{}, err
		}
		out.Exchanges = append(out.Exchanges, ex)
		out.Accepted = out.Accepted && ex.Accepted
		if ex.env == nil {
			out.Accepted = false
			continue
		}
		envs = append(envs, ex.env)
		revisions = append(revisions, revision(jsonModel(definitions[i])))
		for _, s := range historyProperties(pins, jsonModel(definitions[i]), ex.env) {
			out.Accepted = out.Accepted && s == evidencerequest.StatusPass
		}
	}
	out.PeriodFixed = periodFixed(envs, revisions)
	out.Accepted = out.Accepted && out.PeriodFixed == evidencerequest.StatusPass
	return out, nil
}

// ---------------------------------------------------------------------------
// The History properties (ISH §8.3)
// ---------------------------------------------------------------------------

func status(ok bool) string {
	if ok {
		return evidencerequest.StatusPass
	}
	return evidencerequest.StatusFail
}

func historyProperties(pins Pins, d any, env map[string]any) map[string]string {
	form := definitionForm(d)
	props := map[string]string{
		"definition_form":    status(form),
		"definition_binding": status(digestIs(env["derivation"], d)),
	}
	if !form {
		return props
	}
	shape := artifactForm(d, env)
	props["artifact_form"] = status(shape)
	if !shape {
		return props
	}
	props["history_card_content"] = status(cardContent(pins, env))
	props["units"] = status(unitsOK(d, env))
	props["labels"] = status(labelsOK(pins, d, env))
	if str(get(d, "level")) == Standard {
		props["period_alignment"] = status(periodsOK(d, env) && verdictPeriodsOK(d, env))
		props["period_anchor"] = status(anchorOK(d, env))
		props["period_floor"] = status(floorOK(d, env) && verdictFloorOK(d, env))
	}
	return props
}

func definitionForm(d any) bool {
	m, ok := d.(map[string]any)
	if !ok {
		return false
	}
	level := str(m["level"])
	switch level {
	case Standard:
		if !hasKeys(m, append(slices.Clone(common), "period_policy")) {
			return false
		}
	case Detailed:
		if !hasKeys(m, append(slices.Clone(common), "recipient")) {
			return false
		}
	default:
		return false
	}
	if (m["profile"] != Profile && m["profile"] != Profile1 && m["profile"] != Profile2 && m["profile"] != Profile3 && m["profile"] != Profile4) || m["kind"] != "projection" || !equal(m["embeds"], []any{"history_card/1"}) ||
		!equal(m["subjects"], []any{"full_history"}) {
		return false
	}
	name, _ := m["name"].(string)
	var wantCoverage any = map[string]any{"kind": "holder_selected"}
	if level == Standard {
		wantCoverage = map[string]any{"kind": "stream_interval", "rule": "all_records"}
	}
	if !namePattern.MatchString(name) || !equal(m["coverage_declaration"], wantCoverage) {
		return false
	}
	members, ok := m["members"].([]any)
	if !ok {
		return false
	}
	seen := map[string]bool{}
	hasCard := false
	var union []any
	for _, raw := range members {
		mem, ok := raw.(map[string]any)
		if !ok {
			return false
		}
		memberName := string(jcs(mem["name"]))
		if seen[memberName] || (revision(m) >= 3 && mem["name"] == "witness_named") {
			return false
		}
		seen[memberName] = true
		if mem["name"] == "history_card" && mem["required"] == true && mem["derivation"] == "history_card/1" {
			hasCard = true
		}
		for k := range mem {
			if !slices.Contains([]string{"name", "required", "derivation", "reads", "units", "claims"}, k) {
				return false
			}
		}
		us, ok := mem["units"].([]any)
		if !ok || len(us) == 0 {
			return false
		}
		for _, u := range us {
			unit := str(get(u, "unit"))
			if !slices.Contains(units, unit) || (unit == receiptAudit.unit && revision(m) < receiptAudit.since) {
				return false
			}
		}
		// The receipt audit counts are the Standard level's (ISH §4.3, §5.4).
		if mem["name"] == receiptAudit.member && revision(m) >= receiptAudit.since && level != Standard {
			return false
		}
		reads, ok := mem["reads"].([]any)
		if !ok {
			return false
		}
		for _, r := range reads {
			if !slices.ContainsFunc(union, func(x any) bool { return equal(x, r) }) {
				union = append(union, r)
			}
		}
	}
	if revision(m) >= 3 {
		union = append(union, WitnessRead)
	}
	if !hasCard || !equal(m["reads"], nonNil(union)) {
		return false
	}
	if level == Detailed {
		recipient, ok := m["recipient"].(string)
		return ok && recipient != ""
	}
	p, ok := m["period_policy"].(map[string]any)
	if !ok || !hasKeys(p, policyMembers) || p["suppression"] != "complementary" {
		return false
	}
	length, ok1 := evidencerequest.UintValue(p["length_s"])
	minLength, ok2 := evidencerequest.UintValue(p["min_length_s"])
	floor, ok3 := evidencerequest.UintValue(p["floor"])
	return slices.Contains(list(m["excludes"]), any("requester identity")) && ok1 && ok2 && ok3 &&
		length >= minLength && minLength > 0 && floor >= 1
}

func artifactForm(d any, env map[string]any) bool {
	a, ok := env["artifact"].(map[string]any)
	if !ok {
		return false
	}
	names := map[string]bool{}
	required := map[string]bool{}
	for _, raw := range list(get(d, "members")) {
		n := str(get(raw, "name"))
		names[n] = true
		if get(raw, "required") == true {
			required[n] = true
		}
	}
	declared, ok := a["declared"].([]any)
	if !ok {
		return false
	}
	var ds []string
	for i, x := range declared {
		s, ok := x.(string)
		if !ok || !names[s] || (i > 0 && ds[i-1] >= s) {
			return false
		}
		ds = append(ds, s)
	}
	for n := range required {
		if !slices.Contains(ds, n) {
			return false
		}
	}
	want := slices.Clone(artifactFixed)
	if str(get(d, "level")) == Standard {
		want = append(want, "coverage_declaration")
	}
	if revision(d) >= 3 {
		// ISH §8.2: a boolean at both levels, never declared (declared holds
		// only members the definition lists, and /3 definitions list none
		// named witness_named).
		if _, isBool := a["witness_named"].(bool); !isBool || slices.Contains(ds, "witness_named") {
			return false
		}
		want = append(want, "witness_named")
	}
	for _, n := range ds {
		if !slices.Contains(want, n) {
			want = append(want, n)
		}
	}
	if !hasKeys(a, want) {
		return false
	}
	for _, kind := range kindsOf(d) {
		if _, ok := kindTables(env, kind); !ok {
			return false
		}
	}
	anchor, _ := env["anchor"].(map[string]any)
	if !equal(a["anchor"], anchor["digest"]) || !equal(a["derivation"], env["derivation"]) || !equal(a["subject"], env["subject"]) {
		return false
	}
	if raw, ok := a["exchanges"]; ok {
		es, ok := raw.([]any)
		if !ok {
			return false
		}
		for _, e := range es {
			half, ok := halfOf(get(e, "half"))
			if !ok || !equal(half["producer"], env["responder"]) || !signedOK(half, "producer") ||
				!equal(half["client_nonce"], get(e, "client_nonce")) {
				return false
			}
			if _, isRole := roleUnit[str(half["role"])]; !isRole {
				return false
			}
		}
	}
	return true
}

// cardContent is ISH §5.2: the card's checkpoints are signed by a log key,
// in order, and end at the anchor; every receipt covers its checkpoint.
// Receipts under a witness key the pins do not hold are not counted.
func cardContent(pins Pins, env map[string]any) bool {
	a, _ := env["artifact"].(map[string]any)
	c, ok := a["history_card"].(map[string]any)
	if !ok || !digestIs(a["history_card_digest"], c) || !equal(c["anchor"], a["anchor"]) || c["derivation"] != "history_card/1" {
		return false
	}
	history, ok := c["history"].([]any)
	if !ok || len(history) == 0 {
		return false
	}
	var prev map[string]any
	var prevCLL *evidencerequest.CLLCheckpoint
	for i, raw := range history {
		h, _ := raw.(map[string]any)
		if statement, isCLL := h["checkpoint"].(string); isCLL {
			cp, ok := cllEntry(pins, h, statement, prevCLL, i == 0)
			if !ok {
				return false
			}
			prev, prevCLL = nil, cp
			continue
		}
		if prevCLL != nil {
			return false
		}
		cp, ok := h["checkpoint"].(map[string]any)
		if !ok {
			return false
		}
		if !slices.Contains(pins.LogKeys, str(cp["key_id"])) || !signedOK(cp, "key_id") {
			return false
		}
		if prev != nil {
			size, ok1 := evidencerequest.UintValue(cp["log_size"])
			prevSize, ok2 := evidencerequest.UintValue(prev["log_size"])
			at, ok3 := when(cp["timestamp"])
			prevAt, ok4 := when(prev["timestamp"])
			if !ok1 || !ok2 || !ok3 || !ok4 || size < prevSize || !at.After(prevAt) {
				return false
			}
		}
		receipts, ok := h["receipts"].([]any)
		if !ok {
			return false
		}
		for _, rr := range receipts {
			r, ok := rr.(map[string]any)
			if !ok || !digestIs(r["checkpoint"], cp) || !signedOK(r, "witness") {
				return false
			}
		}
		prev = cp
	}
	last, _ := history[len(history)-1].(map[string]any)
	if statement, isCLL := last["checkpoint"].(string); isCLL {
		octets, err := hex.DecodeString(statement)
		return err == nil && equal(a["anchor"], evidencerequest.Digest(octets))
	}
	return digestIs(a["anchor"], last["checkpoint"])
}

// cllEntry checks one history entry whose checkpoint is a hex cll-checkpoint
// statement, as history_card/1 carries it (ER §8.1): signed by a pinned log
// key, no earlier than the entry before it, and extending that entry's
// commitment by the entry's consistency_from_previous proof, which is null
// for the first entry and for a checkpoint of the same size. The form
// carries no witness receipts, so an entry that lists any fails.
func cllEntry(pins Pins, h map[string]any, statement string, prev *evidencerequest.CLLCheckpoint, first bool) (*evidencerequest.CLLCheckpoint, bool) {
	octets, err := hex.DecodeString(statement)
	if err != nil || !hasKeys(h, []string{"checkpoint", "consistency_from_previous"}) {
		return nil, false
	}
	cp, err := evidencerequest.DecodeCLLCheckpoint(octets)
	if err != nil || !slices.Contains(pins.LogKeys, hex.EncodeToString(cp.Key)) || cp.VerifySignature() != nil || cp.VerifyConsistency() != nil {
		return nil, false
	}
	proof := h["consistency_from_previous"]
	if first != (prev == nil) {
		return nil, false
	}
	if prev == nil {
		return cp, proof == nil
	}
	at, ok1 := when(cp.IssuedAt)
	prevAt, ok2 := when(prev.IssuedAt)
	if !ok1 || !ok2 || cp.LogSize < prev.LogSize || !at.After(prevAt) {
		return nil, false
	}
	if cp.LogSize == prev.LogSize {
		return cp, proof == nil && slices.EqualFunc(cp.Commitment, prev.Commitment, bytes.Equal)
	}
	text, isText := proof.(string)
	consistency, err := hex.DecodeString(text)
	if !isText || err != nil || !proofSpans(consistency, prev.LogSize, cp.LogSize) ||
		evidencerequest.VerifyCLLConsistency(prev.Commitment, cp.Commitment, consistency) != nil {
		return nil, false
	}
	return cp, true
}

// proofSpans is whether MMR consistency proof octets are between the two
// signed log sizes, so the proof checked is the one for this pair of
// statements.
func proofSpans(octets []byte, from, to uint64) bool {
	v, err := evidencerequest.DecodeCBOR(octets)
	parts, ok := v.([]any)
	if err != nil || !ok || len(parts) < 2 {
		return false
	}
	a, ok1 := evidencerequest.UintValue(parts[0])
	b, ok2 := evidencerequest.UintValue(parts[1])
	return ok1 && ok2 && a == from && b == to
}

// cutOf is a card checkpoint's time and log size, in either form: the
// vectors' JSON object or a hex cll-checkpoint statement. ok is false when
// the statement cannot be read; its signature is cardContent's to check.
func cutOf(h any) (at any, size any, ok bool) {
	switch cp := get(h, "checkpoint").(type) {
	case map[string]any:
		return cp["timestamp"], cp["log_size"], true
	case string:
		octets, err := hex.DecodeString(cp)
		if err != nil {
			return nil, nil, false
		}
		c, err := evidencerequest.DecodeCLLCheckpoint(octets)
		if err != nil {
			return nil, nil, false
		}
		return c.IssuedAt, c.LogSize, true
	}
	return nil, nil, false
}

// witnessShown is what a verifier shows of witness receipts (ISH §5.2). Under
// Profile3 a receipt in the card or beside the envelope counts only once it
// covers a checkpoint of the card and verifies, and is taken once per
// checkpoint and witness key whatever order its copies come in; one that does
// not is shown not counted, with its reason, and fails nothing.
func witnessShown(pins Pins, d any, env map[string]any, beside []any) WitnessShown {
	history := list(get(get(env["artifact"], "history_card"), "history"))
	out := WitnessShown{Checkpoints: len(history), Revision: revision(d)}
	if out.Revision < 3 {
		for i, h := range history {
			for _, r := range list(get(h, "receipts")) {
				if slices.Contains(pins.WitnessKeys, str(get(r, "witness"))) {
					out.ReceiptsCounted++
				} else {
					at := i
					out.ReceiptsNotCounted = append(out.ReceiptsNotCounted, NotCounted{Checkpoint: &at, Reason: "witness key not configured"})
				}
			}
		}
		return out
	}
	// The first position of each checkpoint digest: a lookup, not a scan, since
	// the receipts beside the envelope are unsigned and may be many.
	position := map[string]int{}
	var all []any
	for i, h := range history {
		if d, ok := checkpointDigest(get(h, "checkpoint")).(string); ok {
			if _, dup := position[d]; !dup {
				position[d] = i
			}
		}
		all = append(all, list(get(h, "receipts"))...)
	}
	carried := len(all) > 0
	all = append(all, beside...)
	seen := map[string]bool{}
	for _, r := range all {
		at, covers := position[str(get(r, "checkpoint"))]
		switch {
		case !covers:
			out.ReceiptsNotCounted = append(out.ReceiptsNotCounted, NotCounted{Reason: "covers no checkpoint of the card"})
			continue
		case !signedOKAny(r, "witness"):
			carried = true
			out.ReceiptsNotCounted = append(out.ReceiptsNotCounted, NotCounted{Checkpoint: &at, Reason: "signature does not verify"})
			continue
		}
		carried = true
		// signedOKAny above holds only for an object.
		key := string(jcs([]any{r.(map[string]any)["checkpoint"], r.(map[string]any)["witness"]}))
		if seen[key] {
			continue
		}
		seen[key] = true
		if slices.Contains(pins.WitnessKeys, str(get(r, "witness"))) {
			out.ReceiptsCounted++
		} else {
			out.ReceiptsNotCounted = append(out.ReceiptsNotCounted, NotCounted{Checkpoint: &at, Reason: "witness key not configured"})
		}
	}
	out.WitnessNamed = get(env["artifact"], "witness_named")
	if !carried {
		out.NoReceipt = NoWitness
		if out.WitnessNamed == true {
			out.NoReceipt = WitnessPending
		}
	}
	return out
}

// checkpointDigest is the digest a receipt names a card entry's checkpoint
// by: of the JCS of a checkpoint object, or of the octets of a hex
// cll-checkpoint statement. nil when there is none.
func checkpointDigest(cp any) any {
	if statement, ok := cp.(string); ok {
		octets, err := hex.DecodeString(statement)
		if err != nil {
			return nil
		}
		return evidencerequest.Digest(octets)
	}
	body := jcs(cp)
	if body == nil {
		return nil
	}
	return evidencerequest.Digest(body)
}

// signedOKAny is signedOK for a value that may not be an object.
func signedOKAny(v any, member string) bool {
	o, ok := v.(map[string]any)
	return ok && signedOK(o, member)
}

// cells are the cells of every period, and false when period_counts is
// present but its periods or cells are not lists of objects.
func cells(env map[string]any) ([]map[string]any, bool) {
	if _, ok := asMap(env["artifact"])["period_counts"]; !ok {
		return nil, true
	}
	periods, ok := get(get(env["artifact"], "period_counts"), "periods").([]any)
	if !ok {
		return nil, false
	}
	var out []map[string]any
	for _, p := range periods {
		raw, ok := get(p, "cells").([]any)
		if !ok {
			return nil, false
		}
		for _, c := range raw {
			m, ok := c.(map[string]any)
			if !ok {
				return nil, false
			}
			out = append(out, m)
		}
	}
	return out, true
}

func unitsOK(d any, env map[string]any) bool {
	byMember := map[string]map[string]bool{}
	for _, raw := range list(get(d, "members")) {
		set := map[string]bool{}
		for _, u := range list(get(raw, "units")) {
			set[str(get(u, "unit"))] = true
		}
		byMember[str(get(raw, "name"))] = set
	}
	all, wellFormed := cells(env)
	if !wellFormed {
		return false
	}
	for _, c := range all {
		u := str(c["unit"])
		if !slices.Contains(units, u) || !byMember["period_counts"][u] {
			return false
		}
	}
	for _, kind := range kindsOf(d) {
		tables, wellFormed := kindTables(env, kind)
		if !wellFormed {
			return false
		}
		for _, table := range tables {
			for _, c := range table.cells() {
				if c["unit"] != kind.unit || !byMember[kind.member][kind.unit] {
					return false
				}
			}
		}
	}
	for _, e := range list(get(env["artifact"], "exchanges")) {
		half, ok := halfOf(get(e, "half"))
		if !ok {
			return false
		}
		unit := str(get(e, "unit"))
		if unit != roleUnit[str(half["role"])] || !byMember["exchanges"][unit] {
			return false
		}
	}
	return true
}

// derive is ISH §7.2: what one exchange's evidence supports, how it is
// shown, and issuer independence ("" when the evidence names none).
func derive(pins Pins, env map[string]any, e any) (label, shownAs, independence string) {
	peerRaw, ok := get(e, "peer_half").(map[string]any)
	if !ok {
		return SelfReported, "one-sided", ""
	}
	untrusted := func() (string, string, string) {
		return SelfReported, "peer half not verified under a trusted key", ""
	}
	peer, ok1 := halfOf(peerRaw)
	half, ok2 := halfOf(get(e, "half"))
	if !ok1 || !ok2 || !signedOK(peer, "producer") {
		return untrusted()
	}
	if equal(peer["producer"], env["responder"]) {
		return SelfReported, "redundant, not corroborating", evidencerequest.StatusFail
	}
	if !slices.Contains(pins.PeerKeys, str(peer["producer"])) {
		return untrusted()
	}
	cited := false
	sum := sha256.Sum256([]byte(str(peerRaw["octets_text"])))
	for _, r := range list(half["references"]) {
		if str(get(r, "citation_purpose")) == "counterparty_half" && str(get(r, "digest")) == hex.EncodeToString(sum[:]) {
			cited = true
		}
	}
	peerRole, halfRole := str(peer["role"]), str(half["role"])
	joined := equal(peer["client_nonce"], half["client_nonce"]) && cited &&
		((peerRole == "served" && halfRole == "requested") || (peerRole == "requested" && halfRole == "served"))
	if !joined {
		return SelfReported, "not joinable", ""
	}
	return PeerConfirmed, peerShown, evidencerequest.StatusNotChecked
}

func exchangesShown(pins Pins, env map[string]any) []ExchangeShown {
	var out []ExchangeShown
	for _, e := range list(get(env["artifact"], "exchanges")) {
		label, shownAs, independence := derive(pins, env, e)
		out = append(out, ExchangeShown{ClientNonce: get(e, "client_nonce"), Claimed: get(e, "label"),
			Derived: label, ShownAs: shownAs, IssuerIndependence: independence})
	}
	return out
}

// labelsOK is ISH §7.3: no label is stronger than its evidence. A Standard
// count is the node's own statement.
func labelsOK(pins Pins, d any, env map[string]any) bool {
	all, wellFormed := cells(env)
	if !wellFormed {
		return false
	}
	for _, c := range all {
		if r, ok := rank[str(c["label"])]; !ok || r > 0 {
			return false
		}
	}
	for _, kind := range kindsOf(d) {
		tables, wellFormed := kindTables(env, kind)
		if !wellFormed {
			return false
		}
		for _, table := range tables {
			for _, c := range table.cells() {
				if c["label"] != SelfReported {
					return false
				}
			}
		}
	}
	shown := exchangesShown(pins, env)
	for i, e := range list(get(env["artifact"], "exchanges")) {
		claimed, ok := rank[str(get(e, "label"))]
		if !ok || claimed > rank[shown[i].Derived] {
			return false
		}
	}
	return true
}

// periodsOK is ISH §6.1: periods aligned to the epoch, the policy's
// length, sorted, closed at the anchor, and complete: no gap, from one
// holding the stream's first record to the last boundary at the anchor.
func periodsOK(d any, env map[string]any) bool {
	p := get(d, "period_policy")
	pc, ok := get(env["artifact"], "period_counts").(map[string]any)
	if !ok || !digestIs(pc["policy"], p) {
		return false
	}
	epoch, ok1 := when(get(p, "epoch"))
	lengthS, ok2 := evidencerequest.UintValue(get(p, "length_s"))
	history := list(get(get(env["artifact"], "history_card"), "history"))
	if !ok1 || !ok2 || lengthS == 0 || lengthS > maxLengthS || len(history) == 0 {
		return false
	}
	length := time.Duration(lengthS) * time.Second
	anchorTime, ok := when(cutTime(history[len(history)-1]))
	if !ok {
		return false
	}
	periods, ok := pc["periods"].([]any)
	if !ok {
		return false
	}
	var prevTo time.Time
	for i, period := range periods {
		start, ok1 := when(get(period, "from"))
		end, ok2 := when(get(period, "to"))
		if !ok1 || !ok2 || start.Sub(epoch)%length != 0 || end.Sub(start) != length || end.After(anchorTime) {
			return false
		}
		if i > 0 && !start.Equal(prevTo) {
			return false
		}
		prevTo = end
	}
	// ISH §6.1 item 3: the stream's first record is committed before the
	// first checkpoint that commits a record, so the first period starts
	// before that checkpoint; the last ends at the last boundary.
	var first time.Time
	found := false
	for _, h := range history {
		at, size, _ := cutOf(h)
		if n, _ := evidencerequest.UintValue(size); n != 0 {
			first, found = mustWhen(at), true
			break
		}
	}
	if !found {
		return len(periods) == 0
	}
	if len(periods) == 0 {
		return false
	}
	firstFrom, _ := when(get(periods[0], "from"))
	lastTo, _ := when(get(periods[len(periods)-1], "to"))
	return firstFrom.Before(first) && anchorTime.Sub(lastTo) < length
}

// anchorOK is ISH §6.1 item 2: the anchor's checkpoint time is a period
// boundary.
func anchorOK(d any, env map[string]any) bool {
	p := get(d, "period_policy")
	history := list(get(get(env["artifact"], "history_card"), "history"))
	if len(history) == 0 {
		return false
	}
	at, ok1 := when(cutTime(history[len(history)-1]))
	epoch, ok2 := when(get(p, "epoch"))
	lengthS, ok3 := evidencerequest.UintValue(get(p, "length_s"))
	return ok1 && ok2 && ok3 && lengthS != 0 && lengthS <= maxLengthS && at.Sub(epoch)%(time.Duration(lengthS)*time.Second) == 0
}

// floorOK is ISH §6.2: a published cell is at least the floor; a suppressed
// cell has no value; a unit's total and all but one of its cells never
// stand published beside one suppressed cell.
func floorOK(d any, env map[string]any) bool {
	floor, ok := evidencerequest.UintValue(get(get(d, "period_policy"), "floor"))
	periods, isList := get(get(env["artifact"], "period_counts"), "periods").([]any)
	if !ok || !isList {
		return false
	}
	for _, period := range periods {
		raw, ok := get(period, "cells").([]any)
		if !ok {
			return false
		}
		var all []map[string]any
		for _, c := range raw {
			cell, ok := c.(map[string]any)
			if !ok {
				return false
			}
			all = append(all, cell)
		}
		for _, c := range all {
			_, suppressed := c["suppressed"]
			if _, hasValue := c["value"]; !hasValue || suppressed != (c["value"] == nil) {
				return false
			}
			if suppressed && c["suppressed"] != "below_floor" && c["suppressed"] != "complementary" {
				return false
			}
			if c["value"] != nil {
				if n, ok := evidencerequest.UintValue(c["value"]); !ok || n < floor {
					return false
				}
			}
		}
		perUnit := map[string]bool{}
		for _, c := range all {
			perUnit[str(c["unit"])] = true
		}
		for unit := range perUnit {
			var total map[string]any
			var parts []map[string]any
			for _, c := range all {
				if str(c["unit"]) != unit {
					continue
				}
				if c["dimension"] == nil {
					if total == nil {
						total = c
					}
				} else {
					parts = append(parts, c)
				}
			}
			if !tableOK(parts, total, floor, revision(d)) {
				return false
			}
		}
	}
	return true
}

// tableOK is ISH §6.2 items 3 and 5 over one table, its dimension cells and its
// total: a published total never stands beside exactly one withheld cell.
// Under Profile1 to Profile3 a cell is listed only when counted, so each withheld cell
// holds at least 1 (and, below the floor, at most floor-1) and the published
// ones never exceed the total, equalling it when none is withheld; a published total whose rest (the total less the
// published cells) is the number of two or more cells withheld, all
// below_floor, or that number times floor-1 fixes each of them; and a total
// is withheld complementary only beside two or more cells withheld
// below_floor. Under Profile2 and Profile3 also (item 6): beside exactly one cell withheld
// below_floor and one complementary, a published total leaves the first two
// or more values, and a total may be withheld complementary there.
func tableOK(parts []map[string]any, total map[string]any, floor uint64, rev int) bool {
	revision1 := rev >= 1
	hidden, allBelow, anyBelow := uint64(0), true, false
	below, complementary := 0, 0
	for _, c := range parts {
		if c["value"] == nil {
			hidden++
			allBelow = allBelow && c["suppressed"] == "below_floor"
			anyBelow = anyBelow || c["suppressed"] == "below_floor"
			switch c["suppressed"] {
			case "below_floor":
				below++
			case "complementary":
				complementary++
			}
		}
	}
	oneAndPartner := hidden == 2 && below == 1 && complementary == 1
	// Under Profile1 to Profile3 a listed cell holds at least 1, which a floor of 1
	// never withholds.
	if revision1 && floor <= 1 && anyBelow {
		return false
	}
	if total == nil {
		return true
	}
	if total["value"] != nil {
		if hidden == 1 {
			return false
		}
		if !revision1 {
			return true
		}
		var published uint64
		smallest, anyPublished := uint64(0), false
		for _, c := range parts {
			if c["value"] != nil {
				n, _ := evidencerequest.UintValue(c["value"])
				if published+n < published {
					return false
				}
				published += n
				if !anyPublished || n < smallest {
					smallest, anyPublished = n, true
				}
			}
		}
		t, _ := evidencerequest.UintValue(total["value"])
		if published > t || t-published < hidden || ((len(parts) > 0 || rev < 2) && hidden == 0 && t != published) {
			return false
		}
		rest := t - published
		// Cells withheld below the floor hold at most floor-1 each: rest is
		// at most hidden*(floor-1), compared without the product overflowing.
		if allBelow && hidden > 0 && (rest/hidden > floor-1 || (rest/hidden == floor-1 && rest%hidden > 0)) {
			return false
		}
		// rest == hidden*(floor-1), without the product overflowing.
		pins := hidden >= 2 && (rest == hidden || (rest%hidden == 0 && rest/hidden == floor-1))
		if allBelow && pins {
			return false
		}
		if rev >= 2 && oneAndPartner {
			return pairValues(rest, smallest, anyPublished, floor) >= 2
		}
		return true
	}
	if revision1 && total["suppressed"] == "complementary" {
		return (hidden >= 2 && allBelow) || (rev >= 2 && oneAndPartner)
	}
	return true
}

// pairValues is how many values ISH §6.2 item 6 leaves, at most 2, for one
// cell withheld below the floor beside its complementary partner, the two
// holding rest: the cell holds 1 to floor-1, the partner at least floor and,
// where a cell is still published (anyPublished), at most the smallest of
// them. It is computed without overflow.
func pairValues(rest, smallest uint64, anyPublished bool, floor uint64) int {
	if floor < 1 || floor == math.MaxUint64 || rest < floor+1 {
		return 0
	}
	lo := uint64(1)
	if anyPublished && rest > smallest && rest-smallest > lo {
		lo = rest - smallest
	}
	hi := floor - 1
	if rest-floor < hi {
		hi = rest - floor
	}
	switch {
	case hi < lo:
		return 0
	case hi == lo:
		return 1
	}
	return 2
}

// coverageReport is ISH §4.2: the coverage declaration's checks.
func coverageReport(d any, env map[string]any) Coverage {
	if str(get(d, "level")) == Detailed {
		return Coverage{DeclaredKind: "holder_selected", Properties: map[string]string{"coverage_declaration_form": evidencerequest.StatusPass},
			RelativeTo: "not asserted"}
	}
	a, _ := env["artifact"].(map[string]any)
	dec, _ := a["coverage_declaration"].(map[string]any)
	want := get(d, "coverage_declaration")
	liveSet := list(dec["live_set"])
	interval, _ := dec["interval"].(map[string]any)
	form := dec != nil && hasKeys(dec, []string{"kind", "rule", "interval", "live_set"}) &&
		equal(dec["kind"], get(want, "kind")) && equal(dec["rule"], get(want, "rule")) &&
		hasKeys(interval, []string{"from", "to"}) && len(liveSet) == 1 &&
		hasKeys(asMap(liveSet[0]), []string{"stream", "checkpoint", "start", "count"}) &&
		equal(get(liveSet[0], "stream"), a["evidence_stream"]) &&
		(interval["from"] != nil || equal(get(liveSet[0], "start"), uint64(0)))
	if !form {
		return Coverage{DeclaredKind: "stream_interval", Properties: map[string]string{"coverage_declaration_form": evidencerequest.StatusFail},
			RelativeTo: relativeTo}
	}
	anchor, _ := env["anchor"].(map[string]any)
	ok := equal(interval["to"], anchor["digest"]) && !equal(interval["from"], interval["to"])
	return Coverage{DeclaredKind: "stream_interval", RelativeTo: relativeTo, Properties: map[string]string{
		"coverage_declaration_form":   evidencerequest.StatusPass,
		"coverage_declaration_anchor": status(ok),
		// ISH §4.2, SH-4: a count of records carries no records to compare.
		"coverage_declaration_population": evidencerequest.StatusNotChecked,
		"coverage_declaration_commitment": evidencerequest.StatusNotChecked,
	}}
}

// periodFixed is ISH §6.1 item 4: every period a History carries is
// carried, with the same cells, by every History at the same or a later
// anchor. Verdict counts are period counts too (ISH §5.3), so the rule holds
// for each kind's count member as for period_counts: a later answer that
// changes or drops a published audit cell fails it as a referee cell would.
// revisions[i] is the profile revision of envs[i]'s definition: a member is a
// kind's only from the revision that has it, and before that a member of the
// name is the host's own, so it is compared only between two answers whose
// revisions both have it.
func periodFixed(envs []map[string]any, revisions []int) string {
	type key struct{ from, to string }
	revisionOf := func(i int) int {
		if i < len(revisions) {
			return revisions[i]
		}
		return 0
	}
	membersOf := func(i, j int) []string {
		members := []string{periodCounts}
		for _, kind := range checkKinds {
			if revisionOf(i) >= kind.since && revisionOf(j) >= kind.since {
				members = append(members, kind.member)
			}
		}
		return members
	}
	periods := func(env map[string]any, member string) map[key]string {
		out := map[key]string{}
		for _, p := range list(get(get(env["artifact"], member), "periods")) {
			out[key{str(get(p, "from")), str(get(p, "to"))}] = string(jcs(get(p, "cells")))
		}
		return out
	}
	answeredAt := func(env map[string]any) time.Time {
		history := list(get(get(env["artifact"], "history_card"), "history"))
		if len(history) == 0 {
			return time.Time{}
		}
		return mustWhen(cutTime(history[len(history)-1]))
	}
	for i, earlier := range envs {
		for j, later := range envs {
			if i != j && !answeredAt(later).Before(answeredAt(earlier)) {
				for _, member := range membersOf(i, j) {
					have := periods(later, member)
					for k, v := range periods(earlier, member) {
						if have[k] != v {
							return evidencerequest.StatusFail
						}
					}
				}
			}
		}
	}
	return evidencerequest.StatusPass
}

// ---------------------------------------------------------------------------
// Helpers over decoded JSON
// ---------------------------------------------------------------------------

// halfOf decodes a half carried as {media_type, octets_text}.
func halfOf(v any) (map[string]any, bool) {
	text, ok := get(v, "octets_text").(string)
	if !ok {
		return nil, false
	}
	h, err := evidencerequest.DecodeJSON([]byte(text))
	m, isMap := h.(map[string]any)
	return m, err == nil && isMap
}

func signedOK(o map[string]any, member string) bool {
	key, err1 := hex.DecodeString(str(o[member]))
	sig, err2 := hex.DecodeString(str(o["sig"]))
	if err1 != nil || err2 != nil || len(key) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	body := make(map[string]any, len(o))
	for k, v := range o {
		if k != "sig" {
			body[k] = v
		}
	}
	data := jcs(body)
	return data != nil && ed25519strict.Verify(key, data, sig)
}

func when(v any) (time.Time, bool) {
	s, ok := v.(string)
	if !ok {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	return t, err == nil
}

// cutTime is the time of a card entry's checkpoint, nil when unreadable.
func cutTime(h any) any {
	at, _, _ := cutOf(h)
	return at
}

func mustWhen(v any) time.Time {
	t, _ := when(v)
	return t
}

func get(v any, key string) any {
	m, _ := v.(map[string]any)
	return m[key]
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func list(v any) []any {
	l, _ := v.([]any)
	return l
}

func nonNil(l []any) []any {
	if l == nil {
		return []any{}
	}
	return l
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func hasKeys(m map[string]any, keys []string) bool {
	if m == nil || len(m) != len(keys) {
		return false
	}
	for _, k := range keys {
		if _, ok := m[k]; !ok {
			return false
		}
	}
	return true
}

func jcs(v any) []byte {
	out, err := evidencerequest.EncodeJCS(v)
	if err != nil {
		return nil
	}
	return out
}

// digestIs is whether x is the digest of v. A value JCS cannot encode has no
// digest, so nothing is its digest.
func digestIs(x, v any) bool {
	body := jcs(v)
	return body != nil && equal(x, evidencerequest.Digest(body))
}

func equal(a, b any) bool {
	ja, jb := jcs(a), jcs(b)
	return ja != nil && jb != nil && bytes.Equal(ja, jb)
}

// jsonModel converts encoding/json numbers to the profile's JSON number
// type, so a definition decoded by either decoder is evaluated alike.
func jsonModel(v any) any {
	switch x := v.(type) {
	case json.Number:
		return evidencerequest.JSONNumber(x)
	case float64:
		if x >= 0 && x <= evidencerequest.MaxSafeInteger && x == float64(uint64(x)) {
			return uint64(x)
		}
		return x
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = jsonModel(item)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, item := range x {
			out[k] = jsonModel(item)
		}
		return out
	}
	return v
}
