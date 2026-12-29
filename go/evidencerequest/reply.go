// SPDX-License-Identifier: Apache-2.0

package evidencerequest

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"

	"github.com/action-state-group/agent-action-capsule/go/internal/ed25519strict"
)

// Verification-material kinds (profile §6.2.1). The first two name the Checkpointed
// Local Log mechanism's proof formats and apply to the record subject only.
const (
	KindCLLCheckpoint     = "cll-checkpoint"
	KindCLLInclusionProof = "cll-inclusion-proof"
	// KindRecordPreimage and KindRecordHeader are the kinds a
	// record_payload/1 answer adds (§6.2.3): the record as committed, and its
	// header when the record binds it only by commitment.
	KindRecordPreimage = "record-preimage"
	KindRecordHeader   = "record-header"
)

// Signer produces a raw Ed25519 signature over the exact bytes given, never
// a pre-hash. Any key custodian (a local key, an HSM, a KMS) can be one.
type Signer interface {
	Sign(ctx context.Context, message []byte) ([]byte, error)
}

// Refusal is a signed answer declining one request (ER §4.2, profile §6.3).
// The signature covers the JCS of request_digest, reason and issued_at
// (ERV A7), and under ProfileID also policy_digest when present
// (profile §6.3, P-69); key_id, sig and detail are outside it. A refusal carries
// no profile member, so which members are signed is a property of the
// request it answers, and every method that depends on it has an Under or
// ForProfile form taking the identifier that request asked for. The forms
// without one, and the identifier "", read the refusal as ER alone does: the
// request named no profile.
type Refusal struct {
	RequestDigest string `json:"request_digest"`
	Reason        string `json:"reason"`
	IssuedAt      string `json:"issued_at"`
	KeyID         string `json:"key_id"`
	Sig           string `json:"sig"`
	// Detail is optional human-readable text. The token, not the prose, is
	// the answer (ER §4.2, P-6).
	Detail string `json:"detail,omitempty"`
	// PolicyDigest is the SHA-256 of the policy document the responder
	// declares (profile §6.3), "" when absent. It is signed only under
	// ProfileID; under ER alone one beside the signed members binds nothing.
	PolicyDigest string `json:"policy_digest,omitempty"`
}

// SigningBody is the exact bytes a refusal signature covers under ER alone:
// the three ERV A7 members, whatever else the refusal carries.
func (r Refusal) SigningBody() ([]byte, error) {
	return r.SigningBodyUnder("")
}

// SigningBodyUnder is the signing input of a refusal answering a request
// that asks for profile (profile §6.3): JCS of issued_at, reason and
// request_digest, and of policy_digest when present and profile is
// ProfileID. Any other identifier signs the three ERV A7 members.
func (r Refusal) SigningBodyUnder(profile string) ([]byte, error) {
	value, signed := r.Value(), map[string]any{}
	for _, k := range refusalSigned {
		signed[k] = value[k]
	}
	if x, ok := value["policy_digest"]; ok && profile == ProfileID {
		signed["policy_digest"] = x
	}
	return EncodeJCS(signed)
}

// Sign returns r with Sig set to signer's signature over SigningBody. KeyID
// must already name signer's public key; it and the signature must have the
// Ed25519 forms, or Sign returns ErrInvalid. A refusal with a PolicyDigest is
// refused: it would ride unsigned; SignUnder with ProfileID signs it.
func (r Refusal) Sign(ctx context.Context, signer Signer) (Refusal, error) {
	return r.SignUnder(ctx, signer, "")
}

// SignUnder is Sign for a refusal answering a request that asks for
// profile, over SigningBodyUnder. A PolicyDigest is signed with the rest, so
// it needs profile ProfileID and must be a digest (profile §6.3); otherwise
// SignUnder returns ErrInvalid instead of building a refusal whose
// policy_digest binds nothing or is malformed.
func (r Refusal) SignUnder(ctx context.Context, signer Signer, profile string) (Refusal, error) {
	if r.PolicyDigest != "" {
		if profile != ProfileID {
			return Refusal{}, fmt.Errorf("%w: policy_digest is signed only under %s; the request asked for %q", ErrInvalid, ProfileID, profile)
		}
		if !IsDigest(r.PolicyDigest) {
			return Refusal{}, fmt.Errorf("%w: policy_digest is not 64 lowercase hex characters", ErrInvalid)
		}
	}
	body, err := r.SigningBodyUnder(profile)
	if err != nil {
		return Refusal{}, err
	}
	sig, err := signEd25519Form(ctx, signer, "key_id", r.KeyID, body)
	if err != nil {
		return Refusal{}, err
	}
	r.Sig = hex.EncodeToString(sig)
	return r, nil
}

// Verify checks the refusal signature offline against its own key_id, over
// SigningBody. It does not check that the reason is registered: a valid
// signature over an unregistered token is still the responder's signed act
// (ERV A13). It is not authentication: anyone can name their own key.
// VerifyFor is.
func (r Refusal) Verify() error {
	return r.VerifyUnder("")
}

// VerifyUnder is Verify for a refusal answering a request that asks for
// profile (profile §6.3). Under ProfileID the signature covers PolicyDigest
// when present, and a PolicyDigest that is not a digest fails it: the signed
// member is malformed. For an identifier this package does not implement,
// the signature verifies when it does over either signing input. "" is a
// request that names no profile; for one whose profile member is the empty
// string use VerifyForAsked.
func (r Refusal) VerifyUnder(profile string) error {
	return r.verifyAsked(askedProfile(profile))
}

// verifyAsked is VerifyUnder for the asked profile as a wire member, absent for
// a request that names none.
func (r Refusal) verifyAsked(asked member) error {
	sig, err := hex.DecodeString(r.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize || hex.EncodeToString(sig) != r.Sig {
		return fmt.Errorf("%w: refusal signature is not 128 lowercase hex characters", ErrInvalid)
	}
	value, _ := readReplyMembers(r.Value())
	if refusalPolicyDigestMalformed(value, asked, Profiles) {
		return fmt.Errorf("%w: policy_digest is signed under %s and is not a digest", ErrInvalid, ProfileID)
	}
	verified, wellFormed := refusalSignatureHolds(value, asked, Profiles, func(body []byte) bool {
		return VerifySignature(r.KeyID, body, sig) == nil
	})
	switch {
	case !verified:
		return fmt.Errorf("%w: signature does not verify", ErrInvalid)
	case !wellFormed:
		return fmt.Errorf("%w: policy_digest is signed and is not a digest", ErrInvalid)
	}
	return nil
}

// VerifyFor authenticates the refusal as the answer of the responder whose
// key is responderKey (lowercase hex) to the request whose digest is
// requestDigest: the key and the digest must be those, the signature must
// verify, and the refusal must conform. It reads the refusal as ER alone does;
// for one answering a request that names a profile use VerifyForProfile.
func (r Refusal) VerifyFor(responderKey, requestDigest string) error {
	return r.VerifyForProfile("", responderKey, requestDigest)
}

// VerifyForProfile is VerifyFor for a refusal answering a request that asks
// for profile: its signature is checked under that identifier (VerifyUnder),
// so a ProfileID request's refusal signs its policy_digest, and it must
// conform under it (ConformingUnder). "" is a request that names no profile;
// for one whose profile member is the empty string use VerifyForAsked.
func (r Refusal) VerifyForProfile(profile, responderKey, requestDigest string) error {
	return r.verifyForAsked(askedProfile(profile), responderKey, requestDigest)
}

// VerifyForAsked is VerifyForProfile for a caller that tells a request that
// names no profile, asked nil, from one whose profile is the empty string,
// which is an identifier no responder implements (profile §3.3 step 4, §6.3).
//
// For nil and for an identifier this package does not implement, a nil error
// does not show that a PolicyDigest the refusal carries was signed, so it is
// not to be reported as the responder's statement.
func (r Refusal) VerifyForAsked(asked *string, responderKey, requestDigest string) error {
	return r.verifyForAsked(askedValue(asked), responderKey, requestDigest)
}

func (r Refusal) verifyForAsked(asked member, responderKey, requestDigest string) error {
	if r.KeyID != responderKey || r.RequestDigest != requestDigest {
		return fmt.Errorf("%w: refusal is not for this request under the pinned responder key", ErrInvalid)
	}
	if err := r.verifyAsked(asked); err != nil {
		return err
	}
	if !r.conformingAsked(asked) {
		profile := asked.value
		if profile == nil {
			profile = ""
		}
		return fmt.Errorf("%w: refusal does not conform under %q", ErrInvalid, profile)
	}
	return nil
}

// Conforming reports whether a verified refusal is a conforming one under
// ER alone: exactly one registered reason, exact case, and
// well-formed members (profile §7.2 reason_registered, issued_at_form).
// issued_at is the profile's seconds form (§5.2); CheckRefusal reads it as
// the request draft alone does. The reasons are the ten of §9.1.
// ConformingUnder checks a refusal to a request that names a profile.
func (r Refusal) Conforming() bool {
	return r.ConformingUnder("")
}

// ConformingUnder is Conforming for a refusal answering a request that asks
// for profile. Under ProfileID a PolicyDigest, being signed, must also be a
// digest (profile §6.3).
func (r Refusal) ConformingUnder(profile string) bool {
	return r.conformingAsked(askedProfile(profile))
}

func (r Refusal) conformingAsked(asked member) bool {
	_, timeOK := ParseProfileTime(r.IssuedAt)
	value, _ := readReplyMembers(r.Value())
	return slices.Contains(RefusalReasons, r.Reason) && timeOK && IsDigest(r.RequestDigest) &&
		!refusalPolicyDigestMalformed(value, asked, Profiles)
}

// Value is the refusal's wire value.
func (r Refusal) Value() map[string]any { //nolint:antislop // exported signature; the wire map that is encoded
	out := map[string]any{"request_digest": r.RequestDigest, "reason": r.Reason, "issued_at": r.IssuedAt, "key_id": r.KeyID, "sig": r.Sig}
	if r.Detail != "" {
		out["detail"] = r.Detail
	}
	if r.PolicyDigest != "" {
		out["policy_digest"] = r.PolicyDigest
	}
	return out
}

// Anchor is the resolved coverage anchor an envelope names (profile §6.2).
// Under min_freshness it also states what the anchor attains, in the type
// the request used: FreshnessSize for a size floor, FreshnessTime for a time.
type Anchor struct {
	Digest        string
	FreshnessSize *uint64
	FreshnessTime string
}

// Value is the anchor's wire value.
func (a Anchor) Value() map[string]any { //nolint:antislop // exported signature; the wire map that is encoded
	out := map[string]any{"digest": a.Digest}
	switch {
	case a.FreshnessSize != nil:
		out["freshness"] = *a.FreshnessSize
	case a.FreshnessTime != "":
		out["freshness"] = a.FreshnessTime
	}
	return out
}

// VerificationEntry names one item of verification material by kind and by
// the SHA-256 of its octets.
type VerificationEntry struct {
	Kind   string
	Digest string
}

// Envelope is the signed artifact response (profile §6.2). It binds the
// canonical Artifact, named by ArtifactDigest, to one request, one resolved
// anchor and the responder's key. Artifact and VerificationContent travel
// beside the signed members; their digests are what is signed.
type Envelope struct {
	Profile             string
	RequestDigest       string
	Subject             Subject
	Derivation          string
	Anchor              Anchor
	ArtifactDigest      string
	Verification        []VerificationEntry
	Responder           string
	IssuedAt            string
	Sig                 string
	Artifact            []byte
	VerificationContent [][]byte
}

// signedValue is the object of the signed members that are present.
func (e Envelope) signedValue() map[string]any { //nolint:antislop // the wire map of the signed members, which Value extends and JCS encodes
	out := map[string]any{
		"profile": e.Profile, "request_digest": e.RequestDigest, "subject": e.Subject.Value(),
		"anchor": e.Anchor.Value(), "artifact_digest": e.ArtifactDigest, "responder": e.Responder, "issued_at": e.IssuedAt,
	}
	if e.Derivation != "" {
		out["derivation"] = e.Derivation
	}
	if len(e.Verification) > 0 {
		entries := make([]any, len(e.Verification))
		for i, entry := range e.Verification {
			entries[i] = map[string]any{"kind": entry.Kind, "digest": entry.Digest}
		}
		out["verification"] = entries
	}
	return out
}

// SigningBody is UTF-8 of JCS over the signed members present (profile
// §6.2): the same bytes whether the envelope travels as JSON or CBOR.
func (e Envelope) SigningBody() ([]byte, error) {
	return EncodeJCS(e.signedValue())
}

// Sign returns e with Sig set to signer's signature over SigningBody.
// Responder must already name signer's public key; it and the signature must
// have the Ed25519 forms, or Sign returns ErrInvalid.
func (e Envelope) Sign(ctx context.Context, signer Signer) (Envelope, error) {
	body, err := e.SigningBody()
	if err != nil {
		return Envelope{}, err
	}
	sig, err := signEd25519Form(ctx, signer, "responder", e.Responder, body)
	if err != nil {
		return Envelope{}, err
	}
	e.Sig = hex.EncodeToString(sig)
	return e, nil
}

// signEd25519Form signs body, refusing a key or signature that no profile
// verifier would read. key is checked before the signer is called. It is a
// check of form, not a verification of the signature.
func signEd25519Form(ctx context.Context, signer Signer, member, key string, body []byte) ([]byte, error) {
	if !IsDigest(key) {
		return nil, fmt.Errorf("%w: %s is not an Ed25519 public key (64 lowercase hex characters)", ErrInvalid, member)
	}
	sig, err := signer.Sign(ctx, body)
	if err != nil {
		return nil, err
	}
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: the signer returned %d bytes, not an Ed25519 signature", ErrInvalid, len(sig))
	}
	return sig, nil
}

// Value is the envelope's wire value: the signed members, the signature,
// and the artifact and verification items beside them.
func (e Envelope) Value() map[string]any { //nolint:antislop // exported signature; the wire map that is encoded
	out := e.signedValue()
	out["sig"] = e.Sig
	out["artifact"] = e.Artifact
	if len(e.VerificationContent) > 0 {
		items := make([]any, len(e.VerificationContent))
		for i, item := range e.VerificationContent {
			items[i] = item
		}
		out["verification_content"] = items
	}
	return out
}

// Verify checks the envelope signature under its own responder key, that
// the artifact hashes to the signed digest, and that each verification item
// hashes to the digest at its position. It does not decide whether the key
// is trusted or whether the artifact answers the request, and it does not
// compare e.Profile with the identifier the request asked for (profile §3.3
// step 5): the Verifier does, and so must a
// caller that accepts an envelope with Verify alone.
func (e Envelope) Verify() error {
	body, err := e.SigningBody()
	if err != nil {
		return err
	}
	sig, err := hex.DecodeString(e.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize || hex.EncodeToString(sig) != e.Sig {
		return fmt.Errorf("%w: envelope signature is not 128 lowercase hex characters", ErrInvalid)
	}
	if err := VerifySignature(e.Responder, body, sig); err != nil {
		return err
	}
	if Digest(e.Artifact) != e.ArtifactDigest {
		return fmt.Errorf("%w: artifact does not hash to its signed digest", ErrInvalid)
	}
	if len(e.Verification) != len(e.VerificationContent) {
		return fmt.Errorf("%w: %d verification entries but %d items", ErrInvalid, len(e.Verification), len(e.VerificationContent))
	}
	for i, item := range e.VerificationContent {
		if Digest(item) != e.Verification[i].Digest {
			return fmt.Errorf("%w: verification item %d does not hash to its signed digest", ErrInvalid, i)
		}
	}
	return nil
}

// VerifySignature checks an Ed25519 signature under a key given as the
// lowercase hex of its raw 32 octets, under strict Ed25519 (A and R canonical
// and not of small order, S < L), as the profile requires and as the Python
// and Rust implementations verify. crypto/ed25519 alone accepts a small-order
// key, which verifies a forged signature over any message (#322).
func VerifySignature(publicKeyHex string, message, signature []byte) error {
	public, err := hex.DecodeString(publicKeyHex)
	if err != nil || len(public) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: key_id is not an Ed25519 public key", ErrInvalid)
	}
	if !ed25519strict.Verify(public, message, signature) {
		return fmt.Errorf("%w: signature does not verify", ErrInvalid)
	}
	return nil
}

// Reply is what a responder sends for one request: exactly one of an
// envelope or a refusal, encoded in the request's own encoding and labelled
// with its media type (profile §11.4.1 rule 3).
type Reply struct {
	Message
	Envelope *Envelope
	Refusal  *Refusal
}

// EncodeReply encodes exactly one of envelope or refusal in the encoding
// mediaType names.
func EncodeReply(mediaType string, envelope *Envelope, refusal *Refusal) (Reply, error) {
	var value map[string]any
	switch {
	case envelope != nil && refusal == nil:
		value = envelope.Value()
	case refusal != nil && envelope == nil:
		value = refusal.Value()
	default:
		return Reply{}, fmt.Errorf("%w: a reply is exactly one of an envelope or a refusal", ErrInvalid)
	}
	octets, err := Encode(mediaType, value)
	if err != nil {
		return Reply{}, err
	}
	return Reply{Message: Message{Octets: octets, MediaType: mediaType}, Envelope: envelope, Refusal: refusal}, nil
}

// ParseReply reads reply octets as carried (profile §1 "Message type"): a
// map carrying artifact_digest is an envelope, one carrying reason is a
// refusal. A map with a duplicate member, one carrying both or neither, or
// one whose members have the wrong types is not a reply this package can
// authenticate, and ParseReply returns an error.
func ParseReply(m Message) (Reply, error) {
	root, err := Decode(m)
	if err != nil {
		return Reply{}, fmt.Errorf("%w: reply: %v", ErrInvalid, err)
	}
	fields, ok := readReplyMembers(root)
	if !ok {
		return Reply{}, fmt.Errorf("%w: reply is not a map", ErrInvalid)
	}
	isEnvelope, isRefusal := fields.artifactDigest.present, fields.reason.present
	switch {
	case isEnvelope && isRefusal:
		return Reply{}, fmt.Errorf("%w: reply carries both artifact_digest and reason", ErrInvalid)
	case isRefusal:
		refusal, err := readRefusal(fields)
		if err != nil {
			return Reply{}, err
		}
		return Reply{Message: m, Refusal: &refusal}, nil
	case isEnvelope:
		envelope, err := readEnvelope(fields, m.MediaType)
		if err != nil {
			return Reply{}, err
		}
		return Reply{Message: m, Envelope: &envelope}, nil
	}
	return Reply{}, fmt.Errorf("%w: reply is neither an envelope nor a refusal; a transport condition", ErrInvalid)
}

// textField is a member read as a text string into a field.
type textField struct {
	name     string
	from     member
	to       *string
	required bool
}

// readTexts reads the fields in order, leaving an absent optional one "".
func readTexts(fields ...textField) error {
	for _, f := range fields {
		if !f.from.present {
			if f.required {
				return fmt.Errorf("%w: %s is missing", ErrInvalid, f.name)
			}
			continue
		}
		text, ok := f.from.text()
		if !ok {
			return fmt.Errorf("%w: %s is not a text string", ErrInvalid, f.name)
		}
		*f.to = text
	}
	return nil
}

func readRefusal(fields replyMembers) (Refusal, error) {
	// policy_digest is read as carried: whether it is signed, and so must be
	// a digest, depends on the request (profile §6.3), so VerifyUnder and
	// ConformingUnder judge it. One that is not text has no Refusal form;
	// CheckRefusalUnder reads such an object.
	var r Refusal
	err := readTexts(
		textField{"request_digest", fields.requestDigest, &r.RequestDigest, true},
		textField{"reason", fields.reason, &r.Reason, true},
		textField{"issued_at", fields.issuedAt, &r.IssuedAt, true},
		textField{"key_id", fields.keyID, &r.KeyID, true},
		textField{"sig", fields.sig, &r.Sig, true},
		textField{"detail", fields.detail, &r.Detail, false},
		textField{"policy_digest", fields.policyDigest, &r.PolicyDigest, false},
	)
	if err != nil {
		return Refusal{}, err
	}
	// "" is the field's absent value, so an empty policy_digest would vanish
	// from Value and a member added after signing would verify.
	if p := fields.policyDigest; p.present && p.value == "" {
		return Refusal{}, fmt.Errorf("%w: policy_digest is empty", ErrInvalid)
	}
	return r, nil
}

func readEnvelope(fields replyMembers, mediaType string) (Envelope, error) {
	var e Envelope
	err := readTexts(
		textField{"profile", fields.profile, &e.Profile, true},
		textField{"request_digest", fields.requestDigest, &e.RequestDigest, true},
		textField{"artifact_digest", fields.artifactDigest, &e.ArtifactDigest, true},
		textField{"responder", fields.responder, &e.Responder, true},
		textField{"issued_at", fields.issuedAt, &e.IssuedAt, true},
		textField{"sig", fields.sig, &e.Sig, true},
		textField{"derivation", fields.derivation, &e.Derivation, false},
	)
	if err != nil {
		return Envelope{}, err
	}
	if fields.derivation.present && e.Derivation == "" {
		return Envelope{}, fmt.Errorf("%w: derivation is present and empty", ErrInvalid)
	}
	subject, ok := ParseSubject(fields.subject.value)
	if !ok {
		return Envelope{}, fmt.Errorf("%w: envelope subject is not one form with conforming content", ErrInvalid)
	}
	e.Subject = subject
	anchor, ok := fields.anchor.value.(map[string]any)
	if !ok {
		return Envelope{}, fmt.Errorf("%w: anchor is not a map", ErrInvalid)
	}
	if e.Anchor.Digest, ok = anchor["digest"].(string); !ok {
		return Envelope{}, fmt.Errorf("%w: anchor.digest is not a text string", ErrInvalid)
	}
	if freshness, present := anchor["freshness"]; present {
		if t, isText := freshness.(string); isText {
			e.Anchor.FreshnessTime = t
		} else if size, ok := UintValue(freshness); ok {
			e.Anchor.FreshnessSize = &size
		} else {
			return Envelope{}, fmt.Errorf("%w: anchor.freshness is neither a size nor a time", ErrInvalid)
		}
	}
	// In sorted order, so the same reply is refused with the same text each time.
	for _, name := range slices.Sorted(maps.Keys(anchor)) {
		if name != "digest" && name != "freshness" {
			return Envelope{}, fmt.Errorf("%w: anchor member %q is not digest or freshness", ErrInvalid, name)
		}
	}
	if fields.verification.present {
		entries, ok := fields.verification.value.([]any)
		if !ok {
			return Envelope{}, fmt.Errorf("%w: verification is not an array", ErrInvalid)
		}
		// Present means there is material (profile §6.2): an empty array
		// would be signed, but SigningBody omits it, so it is refused.
		if len(entries) == 0 {
			return Envelope{}, fmt.Errorf("%w: verification is present and empty", ErrInvalid)
		}
		for _, item := range entries {
			entry, ok := item.(map[string]any)
			kind, kindOK := entry["kind"].(string)
			digest, digestOK := entry["digest"].(string)
			if !ok || !kindOK || !digestOK || len(entry) != 2 {
				return Envelope{}, fmt.Errorf("%w: a verification entry is not {kind, digest}", ErrInvalid)
			}
			e.Verification = append(e.Verification, VerificationEntry{Kind: kind, Digest: digest})
		}
	}
	if e.Artifact, ok = OpaqueBytes(fields.artifact.value, mediaType); !ok {
		return Envelope{}, fmt.Errorf("%w: artifact is not opaque bytes in this encoding", ErrInvalid)
	}
	if fields.verificationContent.present {
		items, ok := fields.verificationContent.value.([]any)
		if !ok {
			return Envelope{}, fmt.Errorf("%w: verification_content is not an array", ErrInvalid)
		}
		for _, item := range items {
			octets, ok := OpaqueBytes(item, mediaType)
			if !ok {
				return Envelope{}, fmt.Errorf("%w: a verification_content item is not opaque bytes", ErrInvalid)
			}
			e.VerificationContent = append(e.VerificationContent, octets)
		}
	}
	return e, nil
}

// RefusalCheck is the three answers about a received refusal object, kept
// apart as the conformance vectors keep them (ERV A13).
type RefusalCheck struct {
	// SignatureValid: sig verifies under key_id over the JCS of the signed
	// members present, whatever their values.
	SignatureValid bool
	// ReasonRegistered: reason is exactly one registered token.
	ReasonRegistered bool
	// Conformant: both, and every member ER §4.2 requires is present and
	// well formed (issued_at an RFC 3339 UTC time, ERV A5).
	Conformant bool
}

// CheckRefusal reads a refusal object received as m and answers the three
// questions of RefusalCheck. It checks shape and self-consistency only: the
// signature is checked under the key the object itself names. It is NOT
// authentication; Refusal.VerifyFor is. It reads the refusal as ER alone
// does, over the three ERV A7 members; CheckRefusalUnder reads one answering
// a request under a named identifier.
func CheckRefusal(m Message) RefusalCheck {
	return CheckRefusalUnder(m, "")
}

// CheckRefusalUnder is CheckRefusal for a refusal answering a request that
// asks for profile (profile §6.3): under ProfileID a policy_digest the refusal
// carries is signed, and one that is not a digest makes it not Conformant;
// under any other identifier it is outside the signature. For an identifier
// this package does not implement, SignatureValid holds when the signature
// verifies over either signing input. "" is a request that names no profile;
// for one whose profile member is the empty string use CheckRefusalAsked.
func CheckRefusalUnder(m Message, profile string) RefusalCheck {
	return checkRefusal(m, askedProfile(profile))
}

// CheckRefusalAsked is CheckRefusalUnder for a caller that tells a request
// that names no profile, asked nil, from one whose profile is the empty
// string, which is an identifier no responder implements (profile §3.3 step 4,
// §6.3). For either, a valid signature does not show that a policy_digest
// the refusal carries was signed.
func CheckRefusalAsked(m Message, asked *string) RefusalCheck {
	return checkRefusal(m, askedValue(asked))
}

func checkRefusal(m Message, asked member) RefusalCheck {
	root, err := Decode(m)
	fields, ok := readReplyMembers(root)
	if err != nil || !ok {
		return RefusalCheck{}
	}
	var check RefusalCheck
	keyID, keyOK := fields.keyID.text()
	sigText, sigOK := fields.sig.text()
	sig, sigErr := hex.DecodeString(sigText)
	wellFormed := false
	if keyOK && sigOK && sigErr == nil && len(sig) == ed25519.SignatureSize && hex.EncodeToString(sig) == sigText {
		check.SignatureValid, wellFormed = refusalSignatureHolds(fields, asked, Profiles, func(body []byte) bool {
			return VerifySignature(keyID, body, sig) == nil
		})
	}
	reason, _ := fields.reason.text()
	check.ReasonRegistered = slices.Contains(RefusalReasons, reason)
	digest, _ := fields.requestDigest.text()
	issuedAt, _ := fields.issuedAt.text()
	_, timeOK := ParseRequestTime(issuedAt)
	check.Conformant = wellFormed && check.ReasonRegistered && IsDigest(digest) && timeOK
	return check
}
