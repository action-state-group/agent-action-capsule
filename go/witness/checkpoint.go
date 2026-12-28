// SPDX-License-Identifier: BSD-3-Clause
package witness

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"
)

// SignedCheckpoint is a CLL checkpoint's fields as its signed COSE statement
// states them. PrevRoot is empty when PrevSize is 0. Timestamp is the
// statement's issued_at text exactly as signed.
type SignedCheckpoint struct {
	LogID     string
	MMRSize   uint64
	Root      string
	KeyID     string
	Timestamp string
	PrevSize  uint64
	PrevRoot  string
}

// ErrCheckpointUnprotectedHeader is the refusal of a checkpoint whose COSE
// unprotected header is not empty. The cll-checkpoint kind is one fixed form,
// tag 18 and an empty unprotected header (interop profile v2, "cll-checkpoint"
// and the well-formedness rule), so such a statement is malformed whatever its
// signature says. The signature does not cover that header, and
// checkpointed-local-log main accepts content there, so this verifier checks
// it itself, before the signature.
var ErrCheckpointUnprotectedHeader = errors.New("checkpoint statement has a non-empty unprotected header")

// HasUnprotectedHeader reports whether a COSE_Sign1 statement's unprotected
// header (the second array element) is anything but the empty map. It reads
// the raw element, so a value COSE's semantic decoding would reject (a
// countersignature label holding text, say) is still seen.
func HasUnprotectedHeader(statement []byte) bool {
	var tagged cbor.Tag
	if cbor.Unmarshal(statement, &tagged) != nil {
		return false
	}
	raw, err := cbor.Marshal(tagged.Content)
	if err != nil {
		return false
	}
	var parts []cbor.RawMessage
	if cbor.Unmarshal(raw, &parts) != nil || len(parts) != 4 {
		return false
	}
	return !bytes.Equal(parts[1], []byte{0xa0})
}

// exactNames decodes a claim into a field by its exact name only: the default
// matches without regard to case, so a signed ISSUED_AT was read as issued_at.
var exactNames, _ = cbor.DecOptions{FieldNameMatching: cbor.FieldNameMatchingCaseSensitive}.DecMode()

// ParseSignedCheckpoint reads a CLL COSE checkpoint statement and verifies it
// under its own key (the protected kid). It proves which key signed the
// statement, not who holds that key.
func ParseSignedCheckpoint(statement []byte) (SignedCheckpoint, error) {
	return ParseSignedCheckpointWithKeys(statement, nil)
}

// ParseSignedCheckpointWithKeys is ParseSignedCheckpoint under the signers the
// caller trusts. A nil trusted keeps the self-contained Ed25519 check; a
// non-nil one, empty included, verifies the statement only under a signer
// trusted for its log (Ed25519 or ML-DSA), never under the key its kid names.
func ParseSignedCheckpointWithKeys(statement []byte, trusted []checkpoint.TrustedSigner) (SignedCheckpoint, error) {
	if HasUnprotectedHeader(statement) {
		return SignedCheckpoint{}, ErrCheckpointUnprotectedHeader
	}
	record, err := checkpoint.ParseRecord(statement)
	if err != nil {
		return SignedCheckpoint{}, err
	}
	if err := VerifyCheckpointRecord(record, trusted); err != nil {
		return SignedCheckpoint{}, err
	}
	// Record.Timestamp is a parsed time; the signed text is what other
	// verifiers compare, so read issued_at from the signed claims.
	var message cose.Sign1Message
	if err := message.UnmarshalCBOR(statement); err != nil {
		return SignedCheckpoint{}, fmt.Errorf("decode checkpoint statement: %w", err)
	}
	var claims struct {
		IssuedAt string `cbor:"issued_at"`
	}
	if err := exactNames.Unmarshal(message.Payload, &claims); err != nil || claims.IssuedAt == "" {
		return SignedCheckpoint{}, fmt.Errorf("checkpoint issued_at is unreadable")
	}
	return SignedCheckpoint{
		LogID: record.LogID, MMRSize: record.MMRSize, Root: record.Root, KeyID: record.KeyID,
		Timestamp: claims.IssuedAt, PrevSize: record.PrevSize, PrevRoot: record.PrevRoot,
	}, nil
}

// VerifyCheckpointRecord is the signature step of
// ParseSignedCheckpointWithKeys on an already parsed record.
func VerifyCheckpointRecord(record checkpoint.Record, trusted []checkpoint.TrustedSigner) error {
	if trusted == nil {
		return record.VerifySignature()
	}
	err := fmt.Errorf("no trusted checkpoint signer")
	for _, signer := range trusted {
		if signer.LogID() != record.LogID {
			continue
		}
		if err = record.VerifySignatureWith(signer); err == nil {
			return nil
		}
	}
	return err
}

// CheckpointDigest is CLL's checkpoint digest: the SHA-256 of the checkpoint
// signing body, the JSON object of v (1), kind (mmr_checkpoint) and the
// signed fields, keys sorted, no whitespace, non-ASCII escaped as \uXXXX.
// It is written by hand because encoding/json escapes HTML characters and
// writes non-ASCII text unescaped.
func CheckpointDigest(signed SignedCheckpoint) [sha256.Size]byte {
	var body strings.Builder
	body.WriteString(`{"key_id":`)
	body.WriteString(pyJSONString(signed.KeyID, true))
	body.WriteString(`,"kind":"mmr_checkpoint","log_id":`)
	body.WriteString(pyJSONString(signed.LogID, true))
	body.WriteString(`,"mmr_size":`)
	body.WriteString(strconv.FormatUint(signed.MMRSize, 10))
	body.WriteString(`,"prev_root":`)
	body.WriteString(pyJSONString(signed.PrevRoot, true))
	body.WriteString(`,"prev_size":`)
	body.WriteString(strconv.FormatUint(signed.PrevSize, 10))
	body.WriteString(`,"root":`)
	body.WriteString(pyJSONString(signed.Root, true))
	body.WriteString(`,"timestamp":`)
	body.WriteString(pyJSONString(signed.Timestamp, true))
	body.WriteString(`,"v":1}`)
	return sha256.Sum256([]byte(body.String()))
}

// pyJSONString writes s as Python's json.dumps does: the short escapes for
// '"', '\\', \b, \f, \n, \r and \t, \u00XX for the other control characters
// and, with ensureASCII, \uXXXX (lowercase hex, UTF-16 surrogate pairs) for
// everything outside printable ASCII, including DEL.
func pyJSONString(s string, ensureASCII bool) string {
	var out strings.Builder
	out.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			out.WriteString(`\"`)
		case '\\':
			out.WriteString(`\\`)
		case '\b':
			out.WriteString(`\b`)
		case '\f':
			out.WriteString(`\f`)
		case '\n':
			out.WriteString(`\n`)
		case '\r':
			out.WriteString(`\r`)
		case '\t':
			out.WriteString(`\t`)
		default:
			switch {
			case r < 0x20:
				fmt.Fprintf(&out, `\u%04x`, r)
			case !ensureASCII || (r >= 0x20 && r <= 0x7e):
				out.WriteRune(r)
			case r > 0xffff:
				high, low := utf16.EncodeRune(r)
				fmt.Fprintf(&out, `\u%04x\u%04x`, high, low)
			default:
				fmt.Fprintf(&out, `\u%04x`, r)
			}
		}
	}
	out.WriteByte('"')
	return out.String()
}
