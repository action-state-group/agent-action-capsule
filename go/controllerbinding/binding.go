// SPDX-License-Identifier: BSD-3-Clause

// Package controllerbinding verifies a Controller Binding v0 binding record
// (spec/controller-binding-v0.md, cited as CB): its form (§3), both
// signatures over the one signing input, each by its key's type (§4, §4.1),
// its window, the revocation
// statements the caller received (§5), a revocation list a using profile
// declared complete (§5.1), and, for same_organization_credentialed,
// a credential through a verifier the caller passes. It reports the binding
// properties of §6.1 in the profile's §7.1 vocabulary, what the binding proves
// (§7 item 2), whether it applies to a pair of keys (§6.2) and the
// issuer_independence that gives (§7 item 4).
//
// A JWT binding (§3.4), ES256 by a P-256 key and pop by an Ed25519 key, is
// read in place of a binding record and reported the same way; its P-256
// key comes in Options.JWKs.
//
// A binding shows only that whoever held each private key signed the record.
// Nothing here establishes who controls a key. The package ships no trust
// anchors, accepted credential issuers or credential verifier: no credential
// format is registered (CB-3), and accepting an issuer is the caller's trust
// policy.
//
// The conformance vectors in vectors/controller-binding-v0 are the package's
// tests.
package controllerbinding

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/action-state-group/agent-action-capsule/go/internal/ed25519strict"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

// Version is the binding_version of a binding record (CB §3.1), and
// RevocationVersion the revocation_version of a revocation statement (§5).
const (
	Version           = "controller-binding/0"
	RevocationVersion = "controller-binding-revocation/0"
	RevocationMethod  = "revocation_statement/0"
)

// The claim types of CB §3.2 and the verification methods this package
// implements.
const (
	ClaimSameController       = "same_controller_asserted"
	ClaimDelegatedBy          = "delegated_by"
	ClaimSameOrganization     = "same_organization_credentialed"
	MethodDualSignature       = "dual_signature/0"
	MethodDualSignatureCredit = "dual_signature_credential/0"
)

// The key types of CB §3.3, and the kind of the Nostr event a bip340 key
// signs with (§4.1, provisional under CB-8).
const (
	KeyEd25519 = "ed25519"
	KeyBIP340  = "bip340"
	KeyP256    = "p256"
	NostrKind  = 3374
)

// maxCreatedAt is the largest created_at a bip340 signature may carry
// (CB §4.1): 2^53 − 1.
const maxCreatedAt = 1<<53 - 1

// The binding properties of CB §6.1.
const (
	PropertyForm       = "controller_binding_form"
	PropertySignatures = "controller_binding_signatures"
	PropertyWindow     = "controller_binding_window"
	PropertyRevocation = "controller_binding_revocation"
	PropertyCredential = "controller_binding_credential"
)

// What a binding proves (CB §7 item 2), in the vectors' words.
const (
	provesControl      = "control of both keys at the ceremony"
	provesCredentialed = "a trusted issuer key states that both keys are held within one organization"
)

// claims maps each claim type to its method and the member it adds (CB §3.2).
var claims = map[string]struct {
	method string
	added  string
	states string
}{
	ClaimSameController: {MethodDualSignature, "", "both key holders state that one controller holds both keys"},
	ClaimDelegatedBy: {MethodDualSignature, "delegator",
		"both key holders state that the delegator delegated to the other key"},
	ClaimSameOrganization: {MethodDualSignatureCredit, "credential",
		"both key holders state that both keys are held within one organization"},
}

var common = []string{"binding_version", "claim", "method", "keys", "issued_at", "not_before", "not_after",
	"revocation", "nonce", "sigs"}

var (
	hex128 = regexp.MustCompile(`^[0-9a-f]{128}$`)
	// p256Key is a p256 key identifier: the SEC 1 compressed point, 66
	// lowercase hex characters (CB §3.3).
	p256Key = regexp.MustCompile(`^0[23][0-9a-f]{64}$`)
	// nonce32 is the nonce of a record naming a bip340 or p256 key (CB §3.1,
	// §9.3, §9.5).
	nonce32 = regexp.MustCompile(`^[0-9a-f]{32,}$`)
)

// Credential is the credential member of a same_organization_credentialed
// record (CB §3.2).
type Credential struct {
	Issuer string `json:"issuer"`
	Method string `json:"method"`
	Digest string `json:"digest"`
}

// CredentialVerifier checks a delivered credential, given as the octets
// transmitted, against the record's credential member and its two bound keys.
// It owns the credential's native method and the caller's trust policy, and
// returns a §7.1 status: PASS only when the credential verifies under
// credential.Issuer, the trust policy accepts that issuer and the credential
// names both keys; FAIL when any of these fails; INCONCLUSIVE when the trust
// policy cannot decide. The package has already checked the digest.
type CredentialVerifier func(octets []byte, credential Credential, keys [2]string) string

// Declaration is what a using profile gives the verifier beside a revocation
// list it declares complete (CB §5.1). It is the asserting party's statement,
// not a finding: under one that counts, controller_binding_revocation is PASS,
// meaning only that no statement in the list applies.
type Declaration struct {
	// Profile is the using profile that names the list.
	Profile string `json:"profile"`
	// AssertedBy is the party the profile names as asserting completeness.
	AssertedBy string `json:"asserted_by"`
	// Binding is the binding digest of the binding the list is for.
	Binding string `json:"binding"`
	// ListDigest is the SHA-256 of the list's octets as transmitted.
	ListDigest string `json:"list_digest"`
	// AsOf is the time up to which the list is asserted complete.
	AsOf string `json:"as_of"`
	// MaxAge is the profile's freshness bound, in seconds.
	MaxAge int64 `json:"max_age"`
}

var declarationMembers = []string{"profile", "asserted_by", "binding", "list_digest", "as_of", "max_age"}

// ParseDeclaration reads a declaration (CB §5.1) from its JSON object: exactly
// the six members, each in its form. An error means the declaration does not
// count. With an error, the returned Declaration still holds profile,
// asserted_by and as_of where each is a text string, so the declaration can
// be reported as delivered.
func ParseDeclaration(octets []byte) (Declaration, error) {
	value, err := evidencerequest.DecodeJSON(octets)
	if err != nil {
		return Declaration{}, fmt.Errorf("the declaration is not one JSON value: %w", err)
	}
	m, ok := value.(map[string]any)
	if !ok {
		return Declaration{}, errors.New("the declaration is not a JSON object")
	}
	var d Declaration
	d.Profile, _ = m["profile"].(string)
	d.AssertedBy, _ = m["asserted_by"].(string)
	d.AsOf, _ = m["as_of"].(string)
	if !hasMembers(m, declarationMembers) {
		return d, errors.New("the declaration does not have exactly " +
			"profile, asserted_by, binding, list_digest, as_of and max_age")
	}
	if _, ok := m["profile"].(string); !ok {
		return d, errors.New("profile is not a text string")
	}
	if _, ok := m["asserted_by"].(string); !ok {
		return d, errors.New("asserted_by is not a text string")
	}
	d.Binding, _ = m["binding"].(string)
	d.ListDigest, _ = m["list_digest"].(string)
	if !evidencerequest.IsDigest(d.Binding) || !evidencerequest.IsDigest(d.ListDigest) {
		return d, errors.New("binding or list_digest is not 64 lowercase hex characters")
	}
	if _, ok := instant(d.AsOf); !ok {
		return d, errors.New("as_of is not a time")
	}
	// An integer token: ParseInt refuses a fraction, an exponent and text.
	number, ok := m["max_age"].(evidencerequest.JSONNumber)
	if !ok {
		return d, errors.New("max_age is not an integer")
	}
	maxAge, err := strconv.ParseInt(string(number), 10, 64)
	if err != nil || maxAge < 0 || maxAge > maxCreatedAt {
		return d, errors.New("max_age is not an integer from 0 to 2^53 - 1")
	}
	d.MaxAge = maxAge
	return d, nil
}

// RevocationList is a revocation list (a JSON array of revocation statements)
// with the declaration a using profile gave beside it (CB §5.1). The caller
// takes the declaration only through the using profile's own channel, never
// from the party presenting the evidence: it is unsigned, and AssertedBy is
// reported as delivered, not as authenticated.
type RevocationList struct {
	// Declaration is the declaration's JSON object as received. One that is
	// not in its form does not count, and the list's entries are still read.
	Declaration []byte
	// List is the list's octets as transmitted.
	List []byte
	// EvaluatedAt is the evaluation time E the freshness bound is checked
	// at; a using profile may pin it.
	EvaluatedAt time.Time
}

// ListReport is how a verifier reports a declaration (CB §6.1): the method of
// a revocation PASS, which it presents as AssertedBy's statement under
// Profile that the list with ListDigest was complete as of AsOf. ListDigest is
// the digest of the octets received; Profile, AssertedBy and AsOf are as
// delivered, empty when not a text string. Counts says whether the
// declaration counts for this binding at the times asked about, and Reason,
// when it does not, why. Reason is a diagnostic, not part of the vectors.
type ListReport struct {
	Profile    string `json:"profile"`
	AssertedBy string `json:"asserted_by"`
	ListDigest string `json:"list_digest"`
	AsOf       string `json:"as_of"`
	Counts     bool   `json:"counts"`
	Reason     string `json:"reason,omitempty"`
}

// Options are what the caller received beside the binding record, and how it
// checks a credential.
type Options struct {
	// Revocations are revocation statements as received (CB §5). One that
	// does not apply to this binding is ignored.
	Revocations [][]byte
	// RevocationList is a revocation list a using profile declared
	// complete, or nil (CB §5.1). Its entries are received statements
	// whether or not the declaration counts.
	RevocationList *RevocationList
	// Credential is the credential as transmitted, or nil when none was
	// delivered.
	Credential []byte
	// CredentialVerifiers checks a credential by its credential.method. A
	// method with no entry is not implemented: NOT_CHECKED.
	CredentialVerifiers map[string]CredentialVerifier
	// JWKs are JSON Web Keys delivered beside a JWT binding, as received
	// (CB §3.4). The one whose RFC 7638 thumbprint is the JWT's kid is its
	// P-256 key; which key to accept for a past time is the caller's trust
	// policy.
	JWKs [][]byte
}

// Report is what a verifier reports for one binding record (CB §7).
type Report struct {
	Claim         string            `json:"claim,omitempty"`
	Keys          []string          `json:"keys,omitempty"`
	Delegator     string            `json:"delegator,omitempty"`
	NotBefore     string            `json:"not_before,omitempty"`
	NotAfter      string            `json:"not_after,omitempty"`
	BindingDigest string            `json:"binding_digest,omitempty"`
	Properties    map[string]string `json:"properties"`
	Proves        []string          `json:"proves"`
	// RevocationList is reported when a revocation list was given.
	RevocationList *ListReport `json:"revocation_list,omitempty"`
}

// Verify checks one binding record, given as the octets received, at the
// times ts: for a pair under IP §6.7.4, each member's issued_at. With no
// time the window is NOT_CHECKED, so the binding does not apply.
func Verify(record []byte, ts []time.Time, opts Options) Report {
	if jwtForm.Match(record) {
		return verifyJWT(record, ts, opts)
	}
	report := Report{Properties: map[string]string{}, Proves: []string{}}
	value, err := evidencerequest.DecodeJSON(record)
	r, ok := value.(map[string]any)
	if err != nil || !ok {
		report.Properties[PropertyForm] = evidencerequest.StatusFail
		return report
	}
	if signingInput, err := evidencerequest.EncodeJCS(without(r, "sigs")); err == nil {
		report.BindingDigest = evidencerequest.Digest(signingInput)
	}
	if c, ok := r["claim"].(string); ok {
		report.Claim = c
	}
	// The keys a record names are reported even when it is malformed, so a
	// pair can be told it is named by a binding that does not apply (§6.2).
	if named, ok := r["keys"].([]any); ok && len(named) == 2 {
		first, ok1 := named[0].(string)
		second, ok2 := named[1].(string)
		if ok1 && ok2 {
			report.Keys = []string{first, second}
		}
	}
	if !wellFormed(r) {
		report.Properties[PropertyForm] = evidencerequest.StatusFail
		return report
	}
	report.Properties[PropertyForm] = evidencerequest.StatusPass
	keys := [2]string{report.Keys[0], report.Keys[1]}
	report.Delegator, _ = r["delegator"].(string)
	report.NotBefore, report.NotAfter = r["not_before"].(string), r["not_after"].(string)

	types := keyTypes(r)
	report.Properties[PropertySignatures] = signatures(r, keys, types)
	notBefore, _ := instant(report.NotBefore)
	notAfter, _ := instant(report.NotAfter)
	windowAndRevocation(&report, keys[:], types[:], notBefore, notAfter, ts, opts)
	if report.Claim == ClaimSameOrganization {
		report.Properties[PropertyCredential] = credential(credentialOf(r), keys, opts)
	}
	if report.Properties[PropertySignatures] == evidencerequest.StatusPass {
		report.Proves = append(report.Proves, provesControl, claims[report.Claim].states)
		if report.Properties[PropertyCredential] == evidencerequest.StatusPass {
			report.Proves = append(report.Proves, provesCredentialed)
		}
	}
	return report
}

// windowAndRevocation sets controller_binding_window and
// controller_binding_revocation (CB §5, §5.1, §6.1), the same for both
// encodings (§3.4).
func windowAndRevocation(report *Report, keys, types []string, notBefore, notAfter time.Time, ts []time.Time,
	opts Options) {
	report.Properties[PropertyWindow] = evidencerequest.StatusPass
	if len(ts) == 0 {
		report.Properties[PropertyWindow] = evidencerequest.StatusNotChecked
	}
	for _, t := range ts {
		if t.Before(notBefore) || !t.Before(notAfter) {
			report.Properties[PropertyWindow] = evidencerequest.StatusFail
		}
	}
	statements := opts.Revocations
	if opts.RevocationList != nil {
		entries, _ := listEntries(opts.RevocationList.List)
		statements = append(slices.Clone(statements), entries...)
	}
	report.Properties[PropertyRevocation] = revocation(report.BindingDigest, keys, types, ts, statements)
	if l := opts.RevocationList; l != nil {
		report.RevocationList = listReport(*l, report.BindingDigest, ts)
		if report.RevocationList.Counts && report.Properties[PropertyRevocation] != evidencerequest.StatusFail {
			report.Properties[PropertyRevocation] = evidencerequest.StatusPass
		}
	}
}

// Applies reports whether the binding applies to the pair of its own two
// keys (CB §6.2): form, signatures and window PASS, and revocation not FAIL.
// The credential never decides it. AppliesTo asks about a given pair.
func (r Report) Applies() bool {
	p := r.Properties
	return p[PropertyForm] == evidencerequest.StatusPass && p[PropertySignatures] == evidencerequest.StatusPass &&
		p[PropertyWindow] == evidencerequest.StatusPass && p[PropertyRevocation] != evidencerequest.StatusFail
}

// Binds reports whether key is one of the two keys the record names. It
// does not say which role the key has: CB §6.2 gives none, except that a
// delegated_by record names its Delegator. A caller that needs the direction
// reads Claim and Delegator; the other key of a delegated_by record is the
// delegate.
func (r Report) Binds(key string) bool { return slices.Contains(r.Keys, key) }

// BindsPair reports whether the record's two keys are exactly a and b, in
// either order (CB §6.2).
func (r Report) BindsPair(a, b string) bool {
	return len(r.Keys) == 2 && ((r.Keys[0] == a && r.Keys[1] == b) || (r.Keys[0] == b && r.Keys[1] == a))
}

// AppliesTo reports whether the binding applies to the pair of keys a and b
// (CB §6.2). The Report must have been made at the pair's times.
func (r Report) AppliesTo(a, b string) bool { return r.BindsPair(a, b) && r.Applies() }

// IssuerIndependence is the issuer_independence a pair gets (CB §7 item 4).
type IssuerIndependence struct {
	Status  string  `json:"status"`
	ShownAs string  `json:"shown_as"`
	Reason  *string `json:"reason"`
}

// PairIndependence is the issuer_independence of a pair signed under keys a
// and b, given every binding report the verifier received for it (CB §9.1).
// A binding never gives PASS (§6.2).
func PairIndependence(a, b string, reports ...Report) IssuerIndependence {
	if a == b {
		reason := "same key"
		return IssuerIndependence{evidencerequest.StatusFail, "redundant, not corroborating", &reason}
	}
	for _, r := range reports {
		if r.AppliesTo(a, b) {
			reason := "controller binding " + r.Claim + " " + r.BindingDigest
			return IssuerIndependence{evidencerequest.StatusFail, "redundant, not corroborating", &reason}
		}
	}
	return IssuerIndependence{evidencerequest.StatusNotChecked, "not corroborating", nil}
}

func without(m map[string]any, name string) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if k != name {
			out[k] = v
		}
	}
	return out
}

func hasMembers(m map[string]any, names []string) bool {
	if len(m) != len(names) {
		return false
	}
	for _, n := range names {
		if _, ok := m[n]; !ok {
			return false
		}
	}
	return true
}

// instant reads a §5.2 time naming a real calendar instant. ok is false when
// it is not one; the zero time is a valid instant, not a sentinel.
func instant(v any) (time.Time, bool) {
	s, _ := v.(string)
	return evidencerequest.ParseProfileTime(s)
}

func isKey(v any) bool {
	s, ok := v.(string)
	return ok && evidencerequest.IsDigest(s)
}

// isKeyOf reports whether v is a key identifier in the form of keyType
// (CB §3.1, §3.3): 66 lowercase hex starting 02 or 03 for p256, and 64
// lowercase hex for every other type, one §3.3 does not list included.
func isKeyOf(v any, keyType string) bool {
	if keyType == KeyP256 {
		s, ok := v.(string)
		return ok && p256Key.MatchString(s)
	}
	return isKey(v)
}

// wellFormed is controller_binding_form (CB §3.1, §3.2).
func wellFormed(r map[string]any) bool {
	claim, ok := r["claim"].(string)
	spec, known := claims[claim]
	if !ok || !known {
		return false
	}
	names := slices.Clone(common)
	if spec.added != "" {
		names = append(names, spec.added)
	}
	if _, ok := r["key_types"]; ok {
		names = append(names, "key_types") // OPTIONAL (§3.1)
	}
	if !hasMembers(r, names) || r["binding_version"] != Version {
		return false
	}
	// A method that §3.2 defines for another claim type is malformed; one it
	// does not define at all is well formed and NOT_CHECKED.
	method, ok := r["method"].(string)
	if !ok {
		return false
	}
	for _, other := range claims {
		if other.method == method && method != spec.method {
			return false
		}
	}
	// key_types first, then each key in the form of the type at its
	// position (§3.1).
	types := [2]string{KeyEd25519, KeyEd25519}
	if listed, present := r["key_types"]; present {
		list, ok := listed.([]any)
		if !ok || len(list) != 2 {
			return false
		}
		for i, t := range list {
			text, ok := t.(string)
			if !ok {
				return false
			}
			types[i] = text
		}
	}
	keys, ok := r["keys"].([]any)
	if !ok || len(keys) != 2 || !isKeyOf(keys[0], types[0]) || !isKeyOf(keys[1], types[1]) ||
		keys[0].(string) >= keys[1].(string) {
		return false // ascending, so also distinct: a key bound to itself states nothing
	}
	issued, ok1 := instant(r["issued_at"])
	notBefore, ok2 := instant(r["not_before"])
	notAfter, ok3 := instant(r["not_after"])
	if !ok1 || !ok2 || !ok3 || notBefore.After(issued) || !issued.Before(notAfter) {
		return false
	}
	if r["revocation"] != RevocationMethod {
		return false
	}
	nonce, ok := r["nonce"].(string)
	if !ok {
		return false
	}
	// A bip340 or p256 key is often a published key, so the nonce alone keeps
	// a listed binding digest from being matched to guessed keys (§9.3, §9.5).
	if (slices.Contains(types[:], KeyBIP340) || slices.Contains(types[:], KeyP256)) && !nonce32.MatchString(nonce) {
		return false
	}
	sigs, ok := r["sigs"].([]any)
	if !ok {
		return false
	}
	for _, s := range sigs {
		entry, ok := s.(map[string]any)
		if !ok || !hasMembers(entry, []string{"key_id", "sig"}) {
			return false
		}
	}
	switch spec.added {
	case "delegator":
		return r["delegator"] == keys[0] || r["delegator"] == keys[1]
	case "credential":
		c, ok := r["credential"].(map[string]any)
		if !ok || !hasMembers(c, []string{"issuer", "method", "digest"}) {
			return false
		}
		_, textMethod := c["method"].(string)
		return isKey(c["issuer"]) && textMethod && isKey(c["digest"])
	}
	return true
}

// keyTypes is each key's type, in the order of keys (CB §3.1): both
// ed25519 when key_types is absent. The record is well formed.
func keyTypes(r map[string]any) [2]string {
	list, ok := r["key_types"].([]any)
	if !ok {
		return [2]string{KeyEd25519, KeyEd25519}
	}
	return [2]string{list[0].(string), list[1].(string)}
}

// signatures is controller_binding_signatures (CB §4): exactly two entries,
// naming keys in order, each verifying over the one signing input by its
// key's type (§4.1).
func signatures(r map[string]any, keys, types [2]string) string {
	if method := r["method"].(string); method != claims[r["claim"].(string)].method {
		return evidencerequest.StatusNotChecked // a method this revision does not define
	}
	for _, t := range types {
		if t != KeyEd25519 && t != KeyBIP340 && t != KeyP256 {
			return evidencerequest.StatusNotChecked // a key type §3.3 does not list
		}
	}
	signingInput, err := evidencerequest.EncodeJCS(without(r, "sigs"))
	sigs := r["sigs"].([]any)
	if err != nil || len(sigs) != 2 {
		return evidencerequest.StatusFail
	}
	for i, s := range sigs {
		entry := s.(map[string]any)
		if entry["key_id"] != keys[i] || !verifySig(keys[i], types[i], entry["sig"], Version, signingInput) {
			return evidencerequest.StatusFail
		}
	}
	return evidencerequest.StatusPass
}

// verifySig checks sig by key, of type keyType, over the signed octets of an
// object of the given version (CB §4.1). A key type §3.3 does not list never
// verifies.
func verifySig(key, keyType string, sig any, version string, signed []byte) bool {
	switch keyType {
	case KeyEd25519:
		return verifyHex(key, sig, signed)
	case KeyBIP340:
		return verifyNostr(key, sig, version, signed)
	case KeyP256:
		return verifyP256Hex(key, sig, signed)
	}
	return false
}

// p256HalfN is n/2 for the order n of P-256: a p256 signature's s is at
// most this (CB §4.1).
var p256HalfN = new(big.Int).Rsh(elliptic.P256().Params().N, 1)

// verifyP256Hex checks a p256 key's hex sig, r || s (CB §4.1).
func verifyP256Hex(key string, sig any, message []byte) bool {
	text, ok := sig.(string)
	if !ok || !hex128.MatchString(text) || !p256Key.MatchString(key) {
		return false
	}
	public, _ := hex.DecodeString(key)
	raw, _ := hex.DecodeString(text)
	return VerifyP256(public, message, raw)
}

// decodeP256 is the point a SEC 1 compressed key names (SEC 1 §2.3.4), or
// nil when the octets are not one: a wrong length or prefix, x >= p (never
// reduced), or an x with no point. UnmarshalCompressed refuses all three.
func decodeP256(key []byte) (x, y *big.Int) {
	return elliptic.UnmarshalCompressed(elliptic.P256(), key)
}

// VerifyP256 checks a p256 signature (CB §4.1): ECDSA on P-256 with SHA-256
// over message, under the SEC 1 compressed key, with signature r || s in 64
// octets, 1 <= r < n and 1 <= s <= n/2. A key that is not a point on P-256,
// x >= p included, verifies nothing.
func VerifyP256(key, message, signature []byte) bool {
	if len(key) != 33 || (key[0] != 2 && key[0] != 3) {
		return false
	}
	x, y := decodeP256(key)
	if x == nil {
		return false
	}
	return verifyECDSA(x, y, message, signature, true)
}

// verifyECDSA checks r || s in 64 octets under the P-256 point (x, y), which
// the caller has checked is on the curve. A p256 signature is low-S (CB
// §4.1); a JWT binding's ES256 signature need not be (§3.4).
func verifyECDSA(x, y *big.Int, message, signature []byte, lowS bool) bool {
	if len(signature) != 64 {
		return false
	}
	curve := elliptic.P256()
	n := curve.Params().N
	r := new(big.Int).SetBytes(signature[:32])
	s := new(big.Int).SetBytes(signature[32:])
	if r.Sign() <= 0 || r.Cmp(n) >= 0 || s.Sign() <= 0 || s.Cmp(n) >= 0 || (lowS && s.Cmp(p256HalfN) > 0) {
		return false
	}
	digest := sha256.Sum256(message)
	return ecdsa.Verify(&ecdsa.PublicKey{Curve: curve, X: x, Y: y}, digest[:], r, s)
}

// verifyHex checks an ed25519 key's hex sig with strict Ed25519. A caller
// reads the result against keys it expects (Binds, BindsPair, AppliesTo),
// and a small-order key would sign any record or revocation for anyone.
func verifyHex(key string, sig any, message []byte) bool {
	text, ok := sig.(string)
	if !ok || !hex128.MatchString(text) {
		return false
	}
	public, err := hex.DecodeString(key)
	if err != nil {
		return false
	}
	raw, _ := hex.DecodeString(text)
	return ed25519strict.Verify(public, message, raw)
}

// verifyNostr checks a bip340 key's sig, {created_at, sig}: the BIP-340
// signature over the id of the Nostr event (NIP-01) of kind 3374, no tags, and
// content <version>:<SHA-256 of signed> (CB §4.1).
func verifyNostr(key string, sig any, version string, signed []byte) bool {
	s, ok := sig.(map[string]any)
	if !ok || !hasMembers(s, []string{"created_at", "sig"}) {
		return false
	}
	text, ok := s["sig"].(string)
	if !ok || !hex128.MatchString(text) {
		return false
	}
	// created_at is an integer token: ParseInt refuses a fraction or an
	// exponent, so 1.0 and 1e3 are not integers here, as in the reference.
	number, ok := s["created_at"].(evidencerequest.JSONNumber)
	if !ok {
		return false
	}
	createdAt, err := strconv.ParseInt(string(number), 10, 64)
	if err != nil || createdAt < 0 || createdAt > maxCreatedAt {
		return false
	}
	digest := sha256.Sum256(signed)
	// key is 64 lowercase hex characters and version and the digest are
	// ASCII with nothing JSON escapes, so this is NIP-01's serialization.
	event := `[0,"` + key + `",` + strconv.FormatInt(createdAt, 10) + `,` + strconv.Itoa(NostrKind) +
		`,[],"` + version + `:` + hex.EncodeToString(digest[:]) + `"]`
	id := sha256.Sum256([]byte(event))
	return verifyBIP340(key, id[:], text)
}

// verifyBIP340 checks a BIP-340 signature, as hex, over a 32-byte message
// under an x-only public key, as hex.
func verifyBIP340(key string, message []byte, sig string) bool {
	rawKey, err := hex.DecodeString(key)
	if err != nil {
		return false
	}
	rawSig, err := hex.DecodeString(sig)
	if err != nil {
		return false
	}
	pub, err := schnorr.ParsePubKey(rawKey)
	if err != nil {
		return false
	}
	parsed, err := schnorr.ParseSignature(rawSig)
	if err != nil {
		return false
	}
	return parsed.Verify(message, pub)
}

// revocation is controller_binding_revocation (CB §5, §6.1) before any
// declaration: FAIL when a received statement applies with revoked_at at or
// before some T, otherwise NOT_CHECKED, since a statement not received cannot
// be excluded (CB-1). Verify raises NOT_CHECKED to PASS under a declaration
// that counts (§5.1).
func revocation(digest string, keys, types []string, ts []time.Time, statements [][]byte) string {
	for _, octets := range statements {
		value, err := evidencerequest.DecodeJSON(octets)
		s, ok := value.(map[string]any)
		if err != nil || !ok || !hasMembers(s, []string{"revocation_version", "binding", "key_id", "revoked_at", "sig"}) ||
			s["revocation_version"] != RevocationVersion || s["binding"] != digest {
			continue
		}
		keyID, _ := s["key_id"].(string)
		at := slices.Index(keys, keyID)
		if at < 0 {
			continue
		}
		keyType := types[at]
		signed, err := evidencerequest.EncodeJCS(without(s, "sig"))
		if err != nil || !verifySig(s["key_id"].(string), keyType, s["sig"], RevocationVersion, signed) {
			continue
		}
		revokedAt, ok := instant(s["revoked_at"])
		if !ok {
			continue
		}
		for _, t := range ts {
			if !revokedAt.After(t) {
				return evidencerequest.StatusFail
			}
		}
	}
	return evidencerequest.StatusNotChecked
}

// listEntries is a revocation list's entries, each re-encoded as its own
// octets so revocation reads it as any received statement; ok is false when
// the list is not a JSON array (CB §5.1).
func listEntries(list []byte) (entries [][]byte, ok bool) {
	value, err := evidencerequest.DecodeJSON(list)
	items, isArray := value.([]any)
	if err != nil || !isArray {
		return nil, false
	}
	for _, item := range items {
		if encoded, err := evidencerequest.EncodeJCS(item); err == nil {
			entries = append(entries, encoded)
		}
	}
	return entries, true
}

// listReport reports the declaration, and whether it counts for the binding
// with this digest at the times ts (CB §5.1).
func listReport(l RevocationList, digest string, ts []time.Time) *ListReport {
	sum := sha256.Sum256(l.List)
	d, err := ParseDeclaration(l.Declaration)
	report := &ListReport{Profile: d.Profile, AssertedBy: d.AssertedBy, ListDigest: hex.EncodeToString(sum[:]),
		AsOf: d.AsOf}
	report.Reason = whyNot(d, err, report.ListDigest, l, digest, ts)
	report.Counts = report.Reason == ""
	return report
}

// whyNot is why a declaration does not count (CB §5.1), or "" when it counts.
func whyNot(d Declaration, err error, received string, l RevocationList, digest string, ts []time.Time) string {
	if err != nil {
		return err.Error()
	}
	if d.Binding != digest {
		return "the declaration names another binding"
	}
	if d.ListDigest != received {
		return "list_digest is not the digest of the list received"
	}
	if _, ok := listEntries(l.List); !ok {
		return "the list is not a JSON array"
	}
	if len(ts) == 0 {
		return "no time T was asked about"
	}
	asOf, _ := instant(d.AsOf)
	for _, t := range ts {
		if asOf.Before(t) {
			return "as_of is earlier than a time asked about" // the list does not cover T
		}
	}
	if asOf.After(l.EvaluatedAt) {
		return "as_of is later than the evaluation time"
	}
	// In whole seconds, so no max_age up to 2^53 - 1 overflows a Duration.
	if l.EvaluatedAt.Unix()-asOf.Unix() > d.MaxAge {
		return "the evaluation time is more than max_age after as_of"
	}
	return ""
}

func credentialOf(r map[string]any) Credential {
	c := r["credential"].(map[string]any)
	return Credential{Issuer: c["issuer"].(string), Method: c["method"].(string), Digest: c["digest"].(string)}
}

// credential is controller_binding_credential (CB §6.1).
func credential(c Credential, keys [2]string, opts Options) string {
	if opts.Credential == nil {
		return evidencerequest.StatusNotPresent
	}
	verify, ok := opts.CredentialVerifiers[c.Method]
	if !ok || verify == nil {
		return evidencerequest.StatusNotChecked
	}
	sum := sha256.Sum256(opts.Credential)
	if hex.EncodeToString(sum[:]) != c.Digest {
		return evidencerequest.StatusFail
	}
	switch status := verify(opts.Credential, c, keys); status {
	case evidencerequest.StatusPass, evidencerequest.StatusFail, evidencerequest.StatusInconclusive:
		return status
	default:
		return evidencerequest.StatusFail // a verifier that returns no status vouches for nothing
	}
}
