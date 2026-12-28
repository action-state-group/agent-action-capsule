// SPDX-License-Identifier: Apache-2.0

package evidencerequest

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/fxamacker/cbor/v2"
)

// ErrInvalid reports input that violates a request, reply or proof shape.
var ErrInvalid = errors.New("evidencerequest: invalid")

// The two encodings a request and its reply travel in (profile §4, §11.4.1
// rule 7). Media types are compared as exact strings.
const (
	MediaTypeJSON = "application/json"
	MediaTypeCBOR = "application/cbor"
)

// Message is octets as carried, with the media type they were carried under.
// A request digest is always over Octets exactly as received.
type Message struct {
	Octets    []byte
	MediaType string
}

// Digest is the SHA-256 of data as 64 lowercase hex characters: the form of
// every digest the draft names (ERV A2). The request digest is Digest of the
// request octets as received, never of a re-encoding (ER §4.2 item 1).
func Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// IsDigest reports whether s is a digest in the form Digest returns.
func IsDigest(s string) bool { return hex64.MatchString(s) }

// maxCBORNesting bounds how deep a received CBOR value may nest: the limit
// every reader shares, the JSON limit (vectors/cbor-nesting/, #504), so a
// request reads the same in its JSON and CBOR bindings. An array, a map or a
// tag around an item is one level; fxamacker's own limit counts arrays and
// maps but a tag only when it wraps a tag, so cborNestsTooDeep checks first.
const maxCBORNesting = canonical.MaxNestingDepth

// errNotWellFormed marks a received map that is not well formed (§5.2): a
// duplicate member, trailing bytes, invalid UTF-8, or a value outside the
// data model.
var errNotWellFormed = errors.New("not well formed")

// JSONNumber is a JSON number token as received. Whether it is a value the
// profile allows (an unsigned integer up to 2^53-1) is decided where a
// defined member is read; an unknown member may hold any number.
type JSONNumber string

// OutsideModel is a received item the profile's data model has no place for
// (a negative or out-of-range integer, a float, a tag, a non-text map key).
// It is kept, not rejected, so an unknown member holding one is ignored,
// except in a CBOR request, which ParseRequest refuses for one at any depth
// (decodeCBORRequest).
type OutsideModel struct{}

// MaxSafeInteger is 2^53-1, the largest integer every JCS implementation
// represents exactly (§5.2).
const MaxSafeInteger = 1<<53 - 1

var unsignedText = regexp.MustCompile(`^(0|[1-9][0-9]{0,15})$`)

// UintValue reads a decoded value as an unsigned integer in [0, 2^53-1].
func UintValue(v any) (uint64, bool) {
	switch n := v.(type) { //nolint:antislop // reads an integer from an arbitrary decoded value
	case uint64:
		return n, n <= MaxSafeInteger
	case JSONNumber:
		if !unsignedText.MatchString(string(n)) {
			return 0, false
		}
		parsed, err := strconv.ParseUint(string(n), 10, 64)
		return parsed, err == nil && parsed <= MaxSafeInteger
	}
	return 0, false
}

// Decode decodes a received object in the encoding its media type names.
// Duplicate members, trailing bytes and invalid UTF-8 are errors. The result
// is the profile's data model: map[string]any, []any, string, bool, nil,
// uint64 (CBOR), JSONNumber (JSON), []byte (CBOR) and OutsideModel.
func Decode(m Message) (any, error) { //nolint:antislop // an arbitrary JSON or CBOR value
	switch m.MediaType {
	case MediaTypeJSON:
		return DecodeJSON(m.Octets)
	case MediaTypeCBOR:
		return DecodeCBOR(m.Octets)
	}
	return nil, fmt.Errorf("%w: media type %q is neither %s nor %s", ErrInvalid, m.MediaType, MediaTypeJSON, MediaTypeCBOR)
}

// DecodeJSON decodes one JSON value. Unlike encoding/json it refuses a
// duplicate member (§5.2), invalid UTF-8 and an unpaired surrogate escape
// (which encoding/json would silently replace with U+FFFD, so a subject
// would match one the requester never named), matches member names exactly
// (no case folding), and keeps numbers as their token text (JSONNumber).
func DecodeJSON(data []byte) (any, error) { //nolint:antislop // an arbitrary JSON value
	if err := canonical.CheckJSONText(data); err != nil {
		return nil, fmt.Errorf("%w: %v", errNotWellFormed, err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	value, err := readJSONValue(decoder, 0)
	if err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing data after the JSON value", errNotWellFormed)
	}
	return value, nil
}

// readJSONValue reads one value enclosed by depth objects and arrays.
func readJSONValue(decoder *json.Decoder, depth int) (any, error) { //nolint:antislop // reads an arbitrary JSON value
	token, err := decoder.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errNotWellFormed, err)
	}
	switch t := token.(type) {
	case json.Delim:
		if depth >= canonical.MaxNestingDepth {
			return nil, fmt.Errorf("%w: nested more than %d levels deep", errNotWellFormed, canonical.MaxNestingDepth)
		}
		switch t {
		case '{':
			object := map[string]any{}
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return nil, fmt.Errorf("%w: %v", errNotWellFormed, err)
				}
				key, ok := keyToken.(string)
				if !ok {
					return nil, fmt.Errorf("%w: member name is not a string", errNotWellFormed)
				}
				if _, duplicate := object[key]; duplicate {
					return nil, fmt.Errorf("%w: duplicate member %q", errNotWellFormed, key)
				}
				if object[key], err = readJSONValue(decoder, depth+1); err != nil {
					return nil, err
				}
			}
			if _, err := decoder.Token(); err != nil {
				return nil, fmt.Errorf("%w: %v", errNotWellFormed, err)
			}
			return object, nil
		case '[':
			array := []any{}
			for decoder.More() {
				item, err := readJSONValue(decoder, depth+1)
				if err != nil {
					return nil, err
				}
				array = append(array, item)
			}
			if _, err := decoder.Token(); err != nil {
				return nil, fmt.Errorf("%w: %v", errNotWellFormed, err)
			}
			return array, nil
		}
		return nil, fmt.Errorf("%w: unexpected %v", errNotWellFormed, t)
	case json.Number:
		return JSONNumber(t), nil
	case string, bool, nil:
		return t, nil
	}
	return nil, fmt.Errorf("%w: unexpected token %v", errNotWellFormed, token)
}

var strictCBOR = func() cbor.DecMode {
	mode, err := cbor.DecOptions{
		DupMapKey:         cbor.DupMapKeyEnforcedAPF,
		MaxNestedLevels:   maxCBORNesting,
		UTF8:              cbor.UTF8RejectInvalid,
		IndefLength:       cbor.IndefLengthAllowed,
		TagsMd:            cbor.TagsAllowed,
		IntDec:            cbor.IntDecConvertNone,
		ExtraReturnErrors: cbor.ExtraDecErrorNone,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return mode
}()

// DecodeCBOR decodes one CBOR data item, such as a reply, into the profile's
// data model. It need not be deterministic, and a value outside the model is
// kept as OutsideModel. A CBOR request is read by ParseRequest instead, which
// refuses both (decodeCBORRequest, profile §5.2); its digest is still over
// the octets as received (ERV digest.json).
func DecodeCBOR(data []byte) (any, error) { //nolint:antislop // an arbitrary CBOR value
	if cborNestsTooDeep(data) {
		return nil, fmt.Errorf("%w: nested more than %d levels deep", errNotWellFormed, canonical.MaxNestingDepth)
	}
	var raw any
	if err := strictCBOR.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("%w: %v", errNotWellFormed, err)
	}
	return fromCBOR(raw), nil
}

func fromCBOR(v any) any { //nolint:antislop // converts an arbitrary CBOR value, keeping its shape
	switch x := v.(type) { //nolint:antislop // walks an arbitrary CBOR value
	case nil, bool, string, []byte:
		return x
	case uint64:
		if x > MaxSafeInteger {
			return OutsideModel{}
		}
		return x
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = fromCBOR(item)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(x))
		for key, item := range x {
			name, ok := key.(string)
			if !ok {
				return OutsideModel{}
			}
			out[name] = fromCBOR(item)
		}
		return out
	}
	return OutsideModel{}
}

// EncodeJCS serializes a profile value (map[string]any, []any, string,
// bool, uint64, JSONNumber, []byte as base64url without padding, nil) as
// UTF-8 of RFC 8785 JCS.
func EncodeJCS(v any) ([]byte, error) {
	converted, err := jsonModel(v)
	if err != nil {
		return nil, err
	}
	return canonical.JCS(converted)
}

func jsonModel(v any) (any, error) { //nolint:antislop // converts an arbitrary profile value for go/canonical
	switch x := v.(type) { //nolint:antislop // walks an arbitrary profile value
	case nil, bool, string:
		return x, nil
	case uint64:
		if x > MaxSafeInteger {
			return nil, fmt.Errorf("%w: integer %d is above 2^53-1", ErrInvalid, x)
		}
		return json.Number(strconv.FormatUint(x, 10)), nil
	case JSONNumber:
		return json.Number(x), nil
	case []byte:
		return base64.RawURLEncoding.EncodeToString(x), nil
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			converted, err := jsonModel(item)
			if err != nil {
				return nil, err
			}
			out[i] = converted
		}
		return out, nil
	case map[string]any:
		out := make(map[string]any, len(x))
		for key, item := range x {
			converted, err := jsonModel(item)
			if err != nil {
				return nil, err
			}
			out[key] = converted
		}
		return out, nil
	}
	return nil, fmt.Errorf("%w: %T has no place in the profile's data model", ErrInvalid, v)
}

var deterministicCBOR = func() cbor.EncMode {
	mode, err := cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		panic(err)
	}
	return mode
}()

// EncodeCBOR serializes a profile value as deterministic CBOR (RFC 8949
// §4.2.1); []byte is a byte string.
func EncodeCBOR(v any) ([]byte, error) {
	if err := cborModel(v); err != nil {
		return nil, err
	}
	return deterministicCBOR.Marshal(v)
}

func cborModel(v any) error {
	switch x := v.(type) { //nolint:antislop // walks an arbitrary profile value
	case nil, bool, string, []byte:
		return nil
	case uint64:
		if x > MaxSafeInteger {
			return fmt.Errorf("%w: integer %d is above 2^53-1", ErrInvalid, x)
		}
		return nil
	case []any:
		for _, item := range x {
			if err := cborModel(item); err != nil {
				return err
			}
		}
		return nil
	case map[string]any:
		for _, item := range x {
			if err := cborModel(item); err != nil {
				return err
			}
		}
		return nil
	}
	return fmt.Errorf("%w: %T has no place in the profile's data model", ErrInvalid, v)
}

// Encode serializes v in the encoding mediaType names: JCS for JSON,
// deterministic CBOR for CBOR.
func Encode(mediaType string, v any) ([]byte, error) {
	switch mediaType {
	case MediaTypeJSON:
		return EncodeJCS(v)
	case MediaTypeCBOR:
		return EncodeCBOR(v)
	}
	return nil, fmt.Errorf("%w: media type %q", ErrInvalid, mediaType)
}

// OpaqueBytes reads an opaque byte value: a byte string in CBOR, base64url
// without padding in JSON (§4).
func OpaqueBytes(v any, mediaType string) ([]byte, bool) {
	switch x := v.(type) { //nolint:antislop // a byte string or its text form, from an arbitrary decoded value
	case []byte:
		return x, mediaType == MediaTypeCBOR
	case string:
		if mediaType != MediaTypeJSON {
			return nil, false
		}
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(x)
		return decoded, err == nil
	}
	return nil, false
}

// ProfileTimeLayout is the §5.2 time form: RFC 3339 UTC, seconds precision.
const ProfileTimeLayout = "2006-01-02T15:04:05Z"

// ProfileTime formats t in the §5.2 form, dropping any fraction.
func ProfileTime(t time.Time) string {
	return t.UTC().Truncate(time.Second).Format(ProfileTimeLayout)
}

var profileTimeForm = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)

// ParseProfileTime reads a time in exactly the §5.2 form: a real instant of
// years 1 to 9999, with seconds 00 to 59.
func ParseProfileTime(s string) (time.Time, bool) {
	if !profileTimeForm.MatchString(s) {
		return time.Time{}, false
	}
	t, err := time.Parse(ProfileTimeLayout, s)
	return t, err == nil && t.Year() > 0
}

var rfc3339UTC = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$`)

// ParseRequestTime reads a time a request carries (deadline, min_freshness):
// an RFC 3339 UTC time (ERV A3, A5). The §5.2 seconds form is what a
// requester following the profile sends; a fraction from a requester
// following the request draft alone is accepted, up to nanoseconds. A longer
// fraction is refused rather than truncated, as the Python and Rust readers do.
func ParseRequestTime(s string) (time.Time, bool) {
	if !rfc3339UTC.MatchString(s) {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	return t, err == nil
}
