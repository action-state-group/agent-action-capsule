// SPDX-License-Identifier: BSD-3-Clause
// Canonicalization and JSON-DIGEST (draft-mih-scitt-agent-action-capsule, §2, §5.1).
//
// JSON-DIGEST := HEX(SHA-256(JCS(v))) using plain RFC 8785 JCS, or SHA-384 for
// a Capsule that declares digest_alg "SHA-384" (the CNSA 2.0 profile).
//
// JCS here is the Agent Action Capsule profile of RFC 8785, not a general
// RFC 8785 serializer: numbers are integers only. Where RFC 8785 would
// serialize a float or an integer beyond ±(2^53−1), JCS returns an error
// instead. Every value it does accept is serialized exactly as RFC 8785
// specifies (negative zero included, written "0").
//
// The profile forbids JSON floating-point numbers in any digest-bearing field (§5.1);
// a float reaching the serializer is a producer error and is rejected.
// Integers outside the ±(2^53−1) JS-safe range are also rejected (digest-reproducibility
// hazard across ECMAScript-Number-based readers).
package canonical

import (
	"cmp"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// MaxSafeInteger is IEEE-754 double Number.MAX_SAFE_INTEGER = 2^53 − 1.
const MaxSafeInteger = int64(1<<53 - 1) // 9007199254740991

// CanonicalizationJCS selects plain RFC 8785 JCS for new Capsule IDs.
const CanonicalizationJCS = "jcs"

// Digest algorithms a Capsule or Re-anchor Statement may declare in
// digest_alg. SHA-256 is the default and is never declared; SHA-384 is the
// CNSA 2.0 profile (draft-mih-scitt-agent-action-capsule-07, Signature
// algorithms).
const (
	DigestAlgSHA256 = "SHA-256"
	DigestAlgSHA384 = "SHA-384"
)

// DigestAlgError is returned when digest_alg is present but is not exactly
// "SHA-384".
type DigestAlgError struct{ Value interface{} }

func (e *DigestAlgError) Error() string {
	return fmt.Sprintf("digest_alg %v is not supported: absent means SHA-256, and the one declared value is \"SHA-384\"", e.Value)
}

// DigestAlg reads the digest_alg declaration of a Capsule or Re-anchor
// Statement: SHA-256 when absent, SHA-384 when exactly "SHA-384", and a
// *DigestAlgError for any other value, an explicit "SHA-256" included.
func DigestAlg(object map[string]interface{}) (string, error) {
	declared, present := object["digest_alg"]
	if !present {
		return DigestAlgSHA256, nil
	}
	if declared != DigestAlgSHA384 {
		return "", &DigestAlgError{Value: declared}
	}
	return DigestAlgSHA384, nil
}

// HexLength is the length of a lowercase-hex digest under alg, or zero.
func HexLength(alg string) int {
	switch alg {
	case DigestAlgSHA256:
		return 2 * sha256.Size
	case DigestAlgSHA384:
		return 2 * sha512.Size384
	}
	return 0
}

// IsHexDigest reports whether v is a lowercase-hex digest of the length alg
// fixes.
func IsHexDigest(v interface{}, alg string) bool {
	s, ok := v.(string)
	if !ok || len(s) != HexLength(alg) || len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !('0' <= s[i] && s[i] <= '9' || 'a' <= s[i] && s[i] <= 'f') {
			return false
		}
	}
	return true
}

// LocalOnlyFields are producer-envelope bookkeeping fields that are NEVER part
// of any capsule_id preimage, under ANY format. The COSE_Sign1 producer envelope
// (signature) and its signing key_id are attached to a ledger line AFTER the
// capsule_id is computed — you cannot hash a signature into the id it signs — so
// they MUST be excluded before recomputing the id, regardless of the declared
// format. This mirrors Python canonical.LOCAL_ONLY_FIELDS (and capsule-emit's
// _LOCAL_ONLY_FIELDS, the producer of these capsules); omitting it makes every
// emitted capsule fail check-2 with capsule_id_mismatch.
var LocalOnlyFields = map[string]bool{
	"signature": true,
	"key_id":    true,
}

// FloatError is returned when a JSON float appears in a digest-bearing field.
// Path is the field's JSON path from the serialized value, such as "$.a.b[0]".
type FloatError struct{ Path string }

func (e *FloatError) Error() string {
	return fmt.Sprintf("float at %s: §5.1 forbids floating-point values in digest-bearing fields", e.Path)
}

// UnsafeIntError is returned when an integer exceeds ±MaxSafeInteger.
type UnsafeIntError struct{ Path string }

func (e *UnsafeIntError) Error() string {
	return fmt.Sprintf("unsafe integer at %s: outside ±%d (§5.1)", e.Path, MaxSafeInteger)
}

// IsFloat returns true if the json.Number represents a floating-point value.
func IsFloat(n json.Number) bool {
	for i := 0; i < len(n); i++ {
		if n[i] == '.' || n[i] == 'e' || n[i] == 'E' {
			return true
		}
	}
	return false
}

// IsUnsafeInt returns true if the integer's magnitude exceeds MaxSafeInteger.
// Pre-condition: !IsFloat(n).
func IsUnsafeInt(n json.Number) bool {
	s := n.String()
	if len(s) > 0 && s[0] == '-' {
		s = s[1:]
	}
	// 9007199254740991 is 16 digits; anything longer is definitely unsafe.
	if len(s) > 16 {
		return true
	}
	if len(s) < 16 {
		return false
	}
	// Equal-length decimal strings have the same numeric ordering as lexicographic.
	return s > "9007199254740991"
}

// nextUTF16Unit yields the next UTF-16 code unit from s starting at byte offset
// idx, using pending to carry a buffered low surrogate (0xDC00..0xDFFF, never 0)
// from an astral rune. Invalid UTF-8 bytes and CESU-8 surrogate encodings decode
// via utf8.DecodeRuneInString to utf8.RuneError (0xFFFD), matching
// utf16.Encode([]rune(s)).
func nextUTF16Unit(s string, idx int, pending uint16) (unit uint16, nextIdx int, nextPending uint16, ok bool) {
	if pending != 0 {
		return pending, idx, 0, true
	}
	if idx >= len(s) {
		return 0, idx, 0, false
	}
	if s[idx] < utf8.RuneSelf {
		return uint16(s[idx]), idx + 1, 0, true
	}
	r, size := utf8.DecodeRuneInString(s[idx:])
	if r <= 0xFFFF {
		return uint16(r), idx + size, 0, true
	}
	r1, r2 := utf16.EncodeRune(r)
	return uint16(r1), idx + size, uint16(r2), true
}

// compareUTF16Cmp compares a and b in RFC 8785 §3.2.3 UTF-16 code-unit order
// without allocating. Ordering invariant: BMP < 0xD800 < astral 0x10000..0x10FFFF
// (surrogate pairs 0xD800..0xDBFF followed by 0xDC00..0xDFFF) < BMP 0xE000..0xFFFF;
// invalid UTF-8 bytes and CESU-8 surrogates map to 0xFFFD, matching
// utf16.Encode([]rune(s)).
func compareUTF16Cmp(a, b string) int {
	i := 0
	for i < len(a) && i < len(b) {
		ca, cb := a[i], b[i]
		if ca >= utf8.RuneSelf || cb >= utf8.RuneSelf {
			break
		}
		if ca != cb {
			return cmp.Compare(ca, cb)
		}
		i++
	}
	if i == len(a) && i == len(b) {
		return 0
	}
	if i == len(a) {
		return -1
	}
	if i == len(b) {
		return 1
	}
	ia, ib := i, i
	var pendA, pendB uint16
	for {
		ua, nextA, nextPendA, okA := nextUTF16Unit(a, ia, pendA)
		ub, nextB, nextPendB, okB := nextUTF16Unit(b, ib, pendB)
		if !okA && !okB {
			return 0
		}
		if !okA {
			return -1
		}
		if !okB {
			return 1
		}
		if ua != ub {
			return cmp.Compare(ua, ub)
		}
		ia, pendA = nextA, nextPendA
		ib, pendB = nextB, nextPendB
	}
}

func sortedKeys(m map[string]interface{}) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, compareUTF16Cmp)
	return keys
}

const (
	hexLower          = "0123456789abcdef"
	jcsPoolMaxBufCap  = 64 << 10
	jcsPoolMaxKeysCap = 256
)

var (
	jcsPool = sync.Pool{
		New: func() any {
			return &jcsScratch{buf: make([]byte, 0, 512), keys: make([]string, 0, 32)}
		},
	}
)

func newTooDeepError() error {
	return errors.New("value is nested too deeply or contains itself")
}

type jcsScratch struct {
	buf  []byte
	keys []string
}

func putJCSScratch(st *jcsScratch) {
	clear(st.keys)
	if cap(st.buf) <= jcsPoolMaxBufCap && cap(st.keys) <= jcsPoolMaxKeysCap {
		st.buf = st.buf[:0]
		st.keys = st.keys[:0]
		jcsPool.Put(st)
	}
}

// appendJCSString appends the RFC 8785 §3.2.2.2 string encoding of s to dst.
// Valid UTF-8 sequences above U+007F pass through unchanged; invalid UTF-8
// bytes are emitted as U+FFFD, matching rune-range iteration.
func appendJCSString(dst []byte, s string) []byte {
	dst = append(dst, '"')
	start := 0
	for i := 0; i < len(s); {
		c := s[i]
		if c >= 0x20 && c < utf8.RuneSelf && c != '"' && c != '\\' {
			i++
			continue
		}
		if c >= utf8.RuneSelf {
			r, size := utf8.DecodeRuneInString(s[i:])
			if r == utf8.RuneError && size == 1 {
				dst = append(dst, s[start:i]...)
				dst = append(dst, '\xef', '\xbf', '\xbd')
				i++
				start = i
				continue
			}
			i += size
			continue
		}
		dst = append(dst, s[start:i]...)
		switch c {
		case '"':
			dst = append(dst, '\\', '"')
		case '\\':
			dst = append(dst, '\\', '\\')
		case '\b':
			dst = append(dst, '\\', 'b')
		case '\t':
			dst = append(dst, '\\', 't')
		case '\n':
			dst = append(dst, '\\', 'n')
		case '\f':
			dst = append(dst, '\\', 'f')
		case '\r':
			dst = append(dst, '\\', 'r')
		default:
			dst = append(dst, '\\', 'u', '0', '0', hexLower[c>>4], hexLower[c&0x0f])
		}
		i++
		start = i
	}
	dst = append(dst, s[start:]...)
	return append(dst, '"')
}

func writeJCSObject(st *jcsScratch, tv map[string]interface{}, skipCapsuleLocal bool) error {
	if len(tv) == 0 {
		st.buf = append(st.buf, '{', '}')
		return nil
	}
	base := len(st.keys)
	for k := range tv {
		if skipCapsuleLocal && (k == "capsule_id" || LocalOnlyFields[k]) {
			continue
		}
		st.keys = append(st.keys, k)
	}
	end := len(st.keys)
	if end-base > 1 {
		slices.SortFunc(st.keys[base:end], compareUTF16Cmp)
	}
	st.buf = append(st.buf, '{')
	for i := base; i < end; i++ {
		if i > base {
			st.buf = append(st.buf, ',')
		}
		k := st.keys[i]
		st.buf = appendJCSString(st.buf, k)
		st.buf = append(st.buf, ':')
		if err := writeJCSValue(st, tv[k]); err != nil {
			return under(err, keyStep(k))
		}
	}
	clear(st.keys[base:end])
	st.keys = st.keys[:base]
	st.buf = append(st.buf, '}')
	return nil
}

func writeJCSValue(st *jcsScratch, v interface{}) error {
	if v == nil {
		st.buf = append(st.buf, "null"...)
		return nil
	}
	switch tv := v.(type) {
	case bool:
		st.buf = strconv.AppendBool(st.buf, tv)
		return nil
	case string:
		st.buf = appendJCSString(st.buf, tv)
		return nil
	case json.Number:
		if IsFloat(tv) {
			return &FloatError{Path: ""}
		}
		if IsUnsafeInt(tv) {
			return &UnsafeIntError{Path: ""}
		}
		if tv == "-0" {
			// RFC 8785 serializes negative zero as "0" (ECMAScript
			// Number::toString); emitting "-0" would give a different digest
			// from every other conforming serializer.
			st.buf = append(st.buf, '0')
			return nil
		}
		st.buf = append(st.buf, tv...)
		return nil
	case []interface{}:
		st.buf = append(st.buf, '[')
		for i, x := range tv {
			if i > 0 {
				st.buf = append(st.buf, ',')
			}
			if err := writeJCSValue(st, x); err != nil {
				return under(err, "["+strconv.Itoa(i)+"]")
			}
		}
		st.buf = append(st.buf, ']')
		return nil
	case map[string]interface{}:
		return writeJCSObject(st, tv, false)
	default:
		return fmt.Errorf("unsupported type %T in JCS serialization", v)
	}
}

// keyStep is a member name as one step of an error's path: ".name", or, for a
// name that would read as something else (empty, or holding a path character
// or a control character), a quoted and escaped `["..."]`, so that the path
// names one field and the message stays on one line.
func keyStep(key string) string {
	if key != "" && !strings.ContainsFunc(key, func(r rune) bool {
		return breaksLine(r) || strings.ContainsRune(`.[]"\`, r)
	}) {
		return "." + key
	}
	var quoted strings.Builder
	for _, r := range string(appendJCSString(nil, key)) {
		// appendJCSString escapes below U+0020 only.
		if breaksLine(r) {
			fmt.Fprintf(&quoted, `\u%04x`, r)
		} else {
			quoted.WriteRune(r)
		}
	}
	return "[" + quoted.String() + "]"
}

// breaksLine is a control character, or U+2028 or U+2029, which also end a line.
func breaksLine(r rune) bool { return unicode.IsControl(r) || r == 0x2028 || r == 0x2029 }

// under puts one step of the way to the refused number in front of the path a
// number error carries, as the error returns up through the value.
func under(err error, step string) error {
	var float *FloatError
	var unsafeInt *UnsafeIntError
	switch {
	case errors.As(err, &float):
		float.Path = step + float.Path
	case errors.As(err, &unsafeInt):
		unsafeInt.Path = step + unsafeInt.Path
	}
	return err
}

func digestBytes(b []byte, alg string) (string, error) {
	switch alg {
	case DigestAlgSHA256:
		h := sha256.Sum256(b)
		var out [2 * sha256.Size]byte
		hex.Encode(out[:], h[:])
		return string(out[:]), nil
	case DigestAlgSHA384:
		h := sha512.Sum384(b)
		var out [2 * sha512.Size384]byte
		hex.Encode(out[:], h[:])
		return string(out[:]), nil
	}
	return "", &DigestAlgError{Value: alg}
}

// JCS returns the RFC 8785 JCS serialization of v as UTF-8 bytes (no normalization).
// A value nested more than MaxNestingDepth levels deep, or one that contains
// itself (only a value built in Go can), is an error rather than a stack
// overflow.
func JCS(v interface{}) ([]byte, error) {
	if TooDeep(v) {
		return nil, newTooDeepError()
	}
	// jcsPool holds only *jcsScratch: New makes one and only putJCSScratch returns one.
	st := jcsPool.Get().(*jcsScratch)
	defer putJCSScratch(st)
	if err := writeJCSValue(st, v); err != nil {
		return nil, under(err, "$")
	}
	out := make([]byte, len(st.buf))
	copy(out, st.buf)
	return out, nil
}

// JSONDigest computes JSON-DIGEST (§2): lowercase-hex SHA-256 of plain RFC 8785 JCS.
func JSONDigest(v interface{}) (string, error) {
	return JSONDigestUnder(v, DigestAlgSHA256)
}

// JSONDigestUnder computes JSON-DIGEST under alg, SHA-256 or SHA-384.
func JSONDigestUnder(v interface{}, alg string) (string, error) {
	if TooDeep(v) {
		return "", newTooDeepError()
	}
	// jcsPool holds only *jcsScratch: New makes one and only putJCSScratch returns one.
	st := jcsPool.Get().(*jcsScratch)
	defer putJCSScratch(st)
	if err := writeJCSValue(st, v); err != nil {
		return "", under(err, "$")
	}
	return digestBytes(st.buf, alg)
}

// ComputeCapsuleID recomputes a format-4 Capsule ID with plain RFC 8785 JCS,
// under the digest algorithm the Capsule declares (DigestAlg). It excludes
// capsule_id and the local-only producer-envelope fields; chain, references,
// canonicalization_id, and digest_alg all participate in the preimage.
func ComputeCapsuleID(capsule map[string]interface{}) (string, error) {
	if capsule["format_version"] != "4" {
		return "", fmt.Errorf("format_version must be \"4\"")
	}
	declared, present := capsule["canonicalization_id"]
	if !present {
		return "", fmt.Errorf("canonicalization_id is required")
	}

	algorithm, ok := declared.(string)
	if !ok {
		return "", fmt.Errorf("canonicalization_id must be a string")
	}
	if algorithm != CanonicalizationJCS {
		return "", fmt.Errorf("unsupported canonicalization_id %q", algorithm)
	}
	digestAlg, err := DigestAlg(capsule)
	if err != nil {
		return "", err
	}
	for k, val := range capsule {
		if k != "capsule_id" && !LocalOnlyFields[k] && tooDeep(val, 1) {
			return "", newTooDeepError()
		}
	}
	// jcsPool holds only *jcsScratch: New makes one and only putJCSScratch returns one.
	st := jcsPool.Get().(*jcsScratch)
	defer putJCSScratch(st)
	if err := writeJCSObject(st, capsule, true); err != nil {
		return "", under(err, "$")
	}
	return digestBytes(st.buf, digestAlg)
}

// CheckMemberNames refuses JSON text in which an object, at any depth, holds
// one member name twice. RFC 8785 defines no canonical form for such text, and
// encoding/json keeps the last member. value is what encoding/json decoded from
// text into an interface{}, text holding that one value; the caller has checked
// its depth (TooDeep). Text with a repeated name writes more members, so more
// colons outside strings, than value holds.
func CheckMemberNames(text []byte, value interface{}) error {
	written, inString := 0, false
	for i := 0; i < len(text); i++ {
		switch c := text[i]; {
		case c == '"':
			inString = !inString
		case inString && c == '\\':
			i++
		case !inString && c == ':':
			written++
		}
	}
	if written != countMembers(value) {
		return fmt.Errorf("an object holds one member name more than once")
	}
	return nil
}

func countMembers(value interface{}) int {
	count := 0
	switch v := value.(type) {
	case map[string]interface{}:
		count = len(v)
		for _, member := range v {
			count += countMembers(member)
		}
	case []interface{}:
		for _, item := range v {
			count += countMembers(item)
		}
	}
	return count
}

// CheckJSONText rejects JSON text whose strings encoding/json would silently
// repair: invalid UTF-8 and unpaired UTF-16 surrogate escapes both decode to
// U+FFFD there, so two different inputs could share one digest. The Rust and
// TypeScript decoders reject both; this brings Go's decode paths in line.
// It does not otherwise validate JSON syntax.
func CheckJSONText(data []byte) error {
	if !utf8.Valid(data) {
		return fmt.Errorf("JSON text is not valid UTF-8")
	}
	inString := false
	pendingHigh := false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if !inString {
			inString = c == '"'
			continue
		}
		if c == '"' {
			if pendingHigh {
				return fmt.Errorf("unpaired high surrogate escape at byte %d", i)
			}
			inString = false
			continue
		}
		if c != '\\' || i+1 >= len(data) {
			if pendingHigh {
				return fmt.Errorf("unpaired high surrogate escape at byte %d", i)
			}
			continue
		}
		i++
		if data[i] != 'u' || i+4 >= len(data) {
			if pendingHigh {
				return fmt.Errorf("unpaired high surrogate escape at byte %d", i)
			}
			continue
		}
		unit, err := strconv.ParseUint(string(data[i+1:i+5]), 16, 16)
		if err != nil {
			return fmt.Errorf("invalid \\u escape at byte %d", i)
		}
		i += 4
		switch {
		case unit >= 0xd800 && unit <= 0xdbff:
			if pendingHigh {
				return fmt.Errorf("unpaired high surrogate escape at byte %d", i)
			}
			pendingHigh = true
		case unit >= 0xdc00 && unit <= 0xdfff:
			if !pendingHigh {
				return fmt.Errorf("unpaired low surrogate escape at byte %d", i)
			}
			pendingHigh = false
		default:
			if pendingHigh {
				return fmt.Errorf("unpaired high surrogate escape at byte %d", i)
			}
		}
	}
	return nil
}
