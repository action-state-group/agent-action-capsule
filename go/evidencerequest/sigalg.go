// SPDX-License-Identifier: Apache-2.0

package evidencerequest

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/action-state-group/agent-action-capsule/go/internal/ed25519strict"
)

// The signature algorithms of ER -05 "Signature Algorithms": the values of
// the optional alg member, the names of the IANA JOSE algorithms registry.
// An object without alg is signed with Ed25519.
const (
	AlgEd25519 = "Ed25519"
	AlgMLDSA65 = "ML-DSA-65"
	AlgMLDSA87 = "ML-DSA-87"
)

// ErrUnresolved is returned when no accepted key matches an object's key
// identifier: the object is unverified (ER -05 "Signature Algorithms",
// "Responder Keys"), which is not a failed verification.
var ErrUnresolved = errors.New("evidencerequest: no accepted key matches the key identifier")

// ObjectKind names a signed object of ER -05 "Reply Encoding". Its signed
// members and the member naming its key differ by kind.
type ObjectKind string

// The four signed objects of ER -05.
const (
	KindEnvelope   ObjectKind = "envelope"
	KindRefusal    ObjectKind = "refusal"
	KindCommitment ObjectKind = "commitment"
	KindStatement  ObjectKind = "statement"
)

// keyMember is the member naming the signing key of each kind.
var keyMember = map[ObjectKind]string{
	KindEnvelope: "responder", KindRefusal: "key_id", KindCommitment: "responder", KindStatement: "key_id",
}

// signedMembers is each kind's signed members as ER -05 lists them, alg
// included: an absent member is left out of the signing input. A commitment
// signs every member but sig.
var signedMembers = map[ObjectKind][]string{
	KindEnvelope: {"profile", "alg", "request_digest", "subject", "derivation", "anchor", "artifact_digest",
		"verification", "responder", "issued_at"},
	KindRefusal:   {"alg", "issued_at", "reason", "request_digest"},
	KindStatement: {"alg", "end", "reason_class", "start"},
}

// SigningInput is the UTF-8 of the JCS of the signed members of an object
// of kind that are present in fields (ER -05 "Signing Input").
func SigningInput(kind ObjectKind, fields map[string]any) ([]byte, error) { //nolint:antislop // exported signature; the signed object is open (a commitment signs every member) and unknown members pass through
	if _, known := keyMember[kind]; !known {
		return nil, fmt.Errorf("%w: unknown object kind %q", ErrInvalid, kind)
	}
	signed := map[string]any{}
	if kind == KindCommitment {
		for name, value := range fields {
			if name != "sig" {
				signed[name] = value
			}
		}
	} else {
		for _, name := range signedMembers[kind] {
			if value, present := fields[name]; present {
				signed[name] = value
			}
		}
	}
	return EncodeJCS(signed)
}

// ObjectAlg is the signature algorithm an object names: Ed25519 when alg is
// absent, else alg, which must be text and one of the three values. Any
// other alg is ErrInvalid: a reply that failed verification, or a
// malformed commitment or statement.
func ObjectAlg(fields map[string]any) (string, error) { //nolint:antislop // exported signature; the signed object is open (a commitment signs every member) and unknown members pass through
	raw, present := fields["alg"]
	if !present {
		return AlgEd25519, nil
	}
	alg, ok := raw.(string)
	if !ok || (alg != AlgEd25519 && alg != AlgMLDSA65 && alg != AlgMLDSA87) {
		return "", fmt.Errorf("%w: alg %v is not Ed25519, ML-DSA-65 or ML-DSA-87", ErrInvalid, raw)
	}
	return alg, nil
}

// coseAlg is the COSE algorithm of an ML-DSA alg value, 0 for Ed25519.
func coseAlg(alg string) int64 {
	switch alg {
	case AlgMLDSA65:
		return cosekey.AlgMLDSA65
	case AlgMLDSA87:
		return cosekey.AlgMLDSA87
	}
	return 0
}

// signatureSize is the signature length alg gives.
func signatureSize(alg string) int {
	if alg == AlgEd25519 {
		return ed25519.SignatureSize
	}
	return cosekey.SignatureSize(coseAlg(alg))
}

// KeyIdentifier is the key identifier of key under ER -05: the raw public
// key of an OKP Ed25519 key, the SHA-256 COSE Key Thumbprint (RFC 9679) of
// an AKP ML-DSA key; lowercase hex either way.
func KeyIdentifier(key cosekey.Key) string {
	if key.Kty == cosekey.KtyOKP {
		return hex.EncodeToString(key.Pub)
	}
	return hex.EncodeToString(cosekey.Thumbprint(key, crypto.SHA256))
}

// VerifyObject checks the signature of an object of kind, given as its
// decoded members, under the keys the verifier accepts for its signer (ER
// -05 "Signature Algorithms"). It returns the algorithm verified. It is
// ErrUnresolved when no accepted key has the object's key identifier, and
// ErrInvalid when alg is not one of the three values, the key identifier or
// signature is not of its form, the matching key's type or algorithm is not
// the object's alg, or the signature does not verify. It checks the
// signature only, not the other members' forms.
func VerifyObject(kind ObjectKind, fields map[string]any, accepted []cosekey.Key) (string, error) { //nolint:antislop // exported signature; the signed object is open (a commitment signs every member) and unknown members pass through
	member, known := keyMember[kind]
	if !known {
		return "", fmt.Errorf("%w: unknown object kind %q", ErrInvalid, kind)
	}
	alg, err := ObjectAlg(fields)
	if err != nil {
		return "", err
	}
	keyID, ok := fields[member].(string)
	if !ok || !IsDigest(keyID) {
		return "", fmt.Errorf("%w: %s is not 64 lowercase hex characters", ErrInvalid, member)
	}
	sigText, ok := fields["sig"].(string)
	sig, decodeErr := hex.DecodeString(sigText)
	if !ok || decodeErr != nil || hex.EncodeToString(sig) != sigText || len(sig) != signatureSize(alg) {
		return "", fmt.Errorf("%w: sig is not a %s signature in lowercase hex (%d bytes)", ErrInvalid, alg, signatureSize(alg))
	}
	body, err := SigningInput(kind, fields)
	if err != nil {
		return "", err
	}
	// An Ed25519 key identifier is the raw key. An ML-DSA one is compared
	// with the SHA-256 thumbprint of every accepted key, whatever its type,
	// so that a key of another type or algorithm is found and refused.
	index := slices.IndexFunc(accepted, func(k cosekey.Key) bool {
		if alg == AlgEd25519 {
			return k.Kty == cosekey.KtyOKP && hex.EncodeToString(k.Pub) == keyID
		}
		return hex.EncodeToString(cosekey.Thumbprint(k, crypto.SHA256)) == keyID
	})
	if index < 0 {
		return "", ErrUnresolved
	}
	key := accepted[index]
	if alg == AlgEd25519 {
		if !ed25519strict.Verify(key.Pub, body, sig) {
			return "", fmt.Errorf("%w: signature does not verify under the Ed25519 key", ErrInvalid)
		}
		return alg, nil
	}
	// cosekey.Verify verifies under an AKP key of the object's alg only, so
	// a matching key of another type or algorithm fails here.
	if !cosekey.Verify(key, coseAlg(alg), body, sig) {
		return "", fmt.Errorf("%w: signature does not verify under an AKP key of alg %s", ErrInvalid, alg)
	}
	return alg, nil
}

// SignObject returns fields with sig set to signer's signature over the
// signing input of an object of kind. fields names the algorithm in alg
// (absent: Ed25519) and the key in the kind's key member, which must have
// the key identifier form; the signature must have the length alg gives, or
// SignObject returns ErrInvalid. For ML-DSA, signer signs the signing input
// with the pure form and the empty context. fields is not modified.
func SignObject(ctx context.Context, kind ObjectKind, fields map[string]any, signer Signer) (map[string]any, error) { //nolint:antislop // exported signature; the signed object is open (a commitment signs every member) and unknown members pass through
	alg, err := ObjectAlg(fields)
	if err != nil {
		return nil, err
	}
	member, known := keyMember[kind]
	if !known {
		return nil, fmt.Errorf("%w: unknown object kind %q", ErrInvalid, kind)
	}
	if keyID, ok := fields[member].(string); !ok || !IsDigest(keyID) {
		return nil, fmt.Errorf("%w: %s is not 64 lowercase hex characters", ErrInvalid, member)
	}
	out := make(map[string]any, len(fields)+1)
	for name, value := range fields {
		if name != "sig" {
			out[name] = value
		}
	}
	body, err := SigningInput(kind, out)
	if err != nil {
		return nil, err
	}
	sig, err := signer.Sign(ctx, body)
	if err != nil {
		return nil, err
	}
	if len(sig) != signatureSize(alg) {
		return nil, fmt.Errorf("%w: the signer returned %d bytes, not a %s signature", ErrInvalid, len(sig), alg)
	}
	out["sig"] = hex.EncodeToString(sig)
	return out, nil
}
