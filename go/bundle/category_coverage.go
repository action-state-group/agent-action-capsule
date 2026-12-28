// SPDX-License-Identifier: BSD-3-Clause
package bundle

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/internal/ed25519strict"
)

// The values of a category_coverage property.
const (
	CoveragePass         = "PASS"
	CoverageFail         = "FAIL"
	CoverageNotPresent   = "NOT_PRESENT"
	CoverageNotChecked   = "NOT_CHECKED"
	CoverageInconclusive = "INCONCLUSIVE"
)

// CategoryStatuses are the per-category statuses: the Evidence Layer -00
// retention states AVAILABLE, PARTIAL, WITHHELD and DELETED, and UNDISCLOSED
// and ABSENT, which Bundle -02 defines.
var CategoryStatuses = []string{"AVAILABLE", "PARTIAL", "WITHHELD", "DELETED", "ABSENT", "UNDISCLOSED"}

// CategoryCoverageProperties are the five properties, in report order.
var CategoryCoverageProperties = []string{
	"category_coverage_form",
	"category_coverage_signature",
	"category_coverage_set_registered",
	"category_coverage_request",
	"category_coverage_consistency",
}

// gatingProperties are the properties whose FAIL makes a strict verdict
// INVALID.
var gatingProperties = map[string]bool{
	"category_coverage_form":        true,
	"category_coverage_signature":   true,
	"category_coverage_consistency": true,
}

// CategoryProperty is one category_coverage property and its value.
type CategoryProperty struct {
	Name  string
	Value string
}

var (
	hex128RE = regexp.MustCompile(`^[0-9a-f]{128}$`)
	// RFC 3986 Section 4.3 absolute-URI, checked at the character level: a
	// scheme, ":", then only unreserved, sub-delims, ":", "@", "/", "?" and
	// well-formed percent-encodings. ASCII only; no fragment ("#"), so no
	// relative reference.
	absoluteURIRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:(?:[A-Za-z0-9._~!$&'()*+,;=:@/?-]|%[0-9A-Fa-f]{2})*$`)
)

// privateSet starts a category set id that is never looked up.
const privateSet = "x-"

// CategoryCoverageSigningInput is
// UTF8(JCS({"category_coverage": <member without signature>, "root": root})).
func CategoryCoverageSigningInput(member map[string]interface{}, root interface{}) ([]byte, error) { //nolint:antislop // exported signature; the signature covers every member as carried, and root is any JSON value
	unsigned := make(map[string]interface{}, len(member))
	for name, value := range member {
		if name != "signature" {
			unsigned[name] = value
		}
	}
	return canonical.JCS(map[string]interface{}{"category_coverage": unsigned, "root": root})
}

// CheckCategoryCoverage returns the five properties of
// bundle["category_coverage"] in report order, or nil when the Bundle carries
// no such member.
//
// categorySets maps each category set the caller knows to its names (a set
// starting "x-" is never looked up). request is the Evidence Request's octets
// as received; nil is no request. recordCategories maps each carried record's
// capsule_id to its category, as the set's rule assigns it (a nil value is a
// record in no category); with a nil map, or when a carried record is not in
// it, consistency is NOT_CHECKED. When the member is malformed, every other
// property is NOT_CHECKED.
func CheckCategoryCoverage(bundle map[string]interface{}, categorySets map[string][]string, request []byte, recordCategories map[string]*string) []CategoryProperty { //nolint:antislop // exported signature; callers pass the Bundle as decoded
	raw, present := bundle["category_coverage"]
	if !present {
		return nil
	}
	values := make([]string, len(CategoryCoverageProperties))
	coverage, ok := wellFormedCoverage(raw)
	if !ok {
		values[0] = CoverageFail
		for i := 1; i < len(values); i++ {
			values[i] = CoverageNotChecked
		}
	} else {
		rawRecords, _ := bundle["records"].([]interface{})
		var recordIDs []string
		for _, rawRecord := range rawRecords {
			record, _ := rawRecord.(map[string]interface{})
			if id, isString := record["capsule_id"].(string); isString {
				recordIDs = append(recordIDs, id)
			}
		}
		values[0] = CoveragePass
		values[1] = coverageSignature(coverage, bundle["root"])
		values[2] = coverageSetRegistered(coverage, categorySets)
		values[3] = coverageRequest(coverage, request)
		values[4] = coverageConsistency(coverage, recordIDs, recordCategories)
	}
	out := make([]CategoryProperty, len(values))
	for i, value := range values {
		out[i] = CategoryProperty{Name: CategoryCoverageProperties[i], Value: value}
	}
	return out
}

// coverageFails reports whether a gating property is FAIL.
func coverageFails(properties []CategoryProperty) bool {
	for _, property := range properties {
		if gatingProperties[property.Name] && property.Value == CoverageFail {
			return true
		}
	}
	return false
}

// coverageMember is a well-formed category_coverage member.
type coverageMember struct {
	raw map[string]interface{} //nolint:antislop // the member as carried: its signature covers every member but signature
	set string
	// statuses is each declared category's status.
	statuses map[string]string
	// requestDigest is empty when the member states none.
	requestDigest string
	// signed is set with signer.key_id and signature, 64 and 128 lowercase hex.
	signed           bool
	keyID, signature string
}

func wellFormedCoverage(raw interface{}) (coverageMember, bool) {
	var out, malformed coverageMember
	object, ok := raw.(map[string]interface{})
	if !ok {
		return malformed, false
	}
	out.raw = object
	if out.set, ok = object["set"].(string); !ok || out.set == "" {
		return malformed, false
	}
	categories, ok := object["categories"].(map[string]interface{})
	if !ok || len(categories) == 0 {
		return malformed, false
	}
	out.statuses = make(map[string]string, len(categories))
	for name, rawEntry := range categories {
		entry, ok := rawEntry.(map[string]interface{})
		if name == "" || !ok {
			return malformed, false
		}
		status, _ := entry["status"].(string)
		if !knownStatus(status) {
			return malformed, false
		}
		uri, hasURI := entry["policy_uri"]
		if text, isString := uri.(string); hasURI && (!isString || !absoluteURIRE.MatchString(text)) {
			return malformed, false
		}
		if status == "UNDISCLOSED" && !hasURI {
			return malformed, false
		}
		out.statuses[name] = status
	}
	if digest, present := object["request_digest"]; present {
		text, isString := digest.(string)
		if !isString || !hex64RE.MatchString(text) {
			return malformed, false
		}
		out.requestDigest = text
	}
	rawSigner, hasSigner := object["signer"]
	rawSignature, hasSignature := object["signature"]
	if hasSigner != hasSignature {
		return malformed, false
	}
	if hasSigner {
		signer, ok := rawSigner.(map[string]interface{})
		if !ok {
			return malformed, false
		}
		keyID, isString := signer["key_id"].(string)
		if !isString || !hex64RE.MatchString(keyID) {
			return malformed, false
		}
		signature, isString := rawSignature.(string)
		if !isString || !hex128RE.MatchString(signature) {
			return malformed, false
		}
		out.signed, out.keyID, out.signature = true, keyID, signature
	}
	return out, true
}

func knownStatus(status string) bool {
	for _, known := range CategoryStatuses {
		if status == known {
			return true
		}
	}
	return false
}

func coverageSignature(coverage coverageMember, root interface{}) string {
	if !coverage.signed {
		return CoverageNotPresent
	}
	signingInput, err := CategoryCoverageSigningInput(coverage.raw, root)
	if err != nil {
		return CoverageFail // no canonical signing input, so nothing the signature can cover
	}
	// The form check has made both 64 and 128 lowercase hex digits.
	key, _ := hex.DecodeString(coverage.keyID)
	signature, _ := hex.DecodeString(coverage.signature)
	// Strict Ed25519, as the Python reference reads it: a small-order or
	// non-canonical key or R, or S >= L, never verifies.
	if !ed25519strict.Verify(ed25519.PublicKey(key), signingInput, signature) {
		return CoverageFail
	}
	return CoveragePass
}

func coverageSetRegistered(coverage coverageMember, categorySets map[string][]string) string {
	if strings.HasPrefix(coverage.set, privateSet) {
		return CoverageNotPresent
	}
	known, found := categorySets[coverage.set]
	if !found || known == nil {
		return CoverageInconclusive
	}
	names := make(map[string]bool, len(known))
	for _, name := range known {
		names[name] = true
	}
	for name := range coverage.statuses {
		if !names[name] {
			return CoverageFail
		}
	}
	return CoveragePass
}

func coverageRequest(coverage coverageMember, request []byte) string {
	if request == nil {
		return CoverageNotChecked
	}
	// The digest is over the octets as received, so it is checked before (and
	// whether or not) they parse.
	if coverage.requestDigest != "" {
		sum := sha256.Sum256(request)
		if coverage.requestDigest != hex.EncodeToString(sum[:]) {
			return CoverageFail
		}
	}
	parsed, err := decodeRequest(request)
	if err != nil {
		return CoverageNotChecked
	}
	object, ok := parsed.(map[string]interface{})
	if !ok {
		return CoverageNotChecked
	}
	rawAsked, present := object["categories"]
	if !present {
		return CoverageNotPresent
	}
	asked, _ := rawAsked.(map[string]interface{})
	set, setOK := asked["set"].(string)
	rawNames, namesOK := asked["names"].([]interface{})
	if !setOK || !namesOK || len(rawNames) == 0 {
		return CoverageNotChecked // a malformed request is the requester's to fix, not the producer's failure
	}
	names := make([]string, len(rawNames))
	distinct := make(map[string]bool, len(rawNames))
	for i, rawName := range rawNames {
		name, isString := rawName.(string)
		if !isString || distinct[name] {
			return CoverageNotChecked
		}
		names[i], distinct[name] = name, true
	}
	if set != coverage.set {
		return CoverageFail
	}
	for _, name := range names {
		if _, declared := coverage.statuses[name]; !declared {
			return CoverageFail
		}
	}
	return CoveragePass
}

var errRequestJSON = errors.New("not a strict JSON text")

// decodeRequest reads the request octets strictly: UTF-8, exactly one JSON
// value, no repeated member name in any object and no unpaired surrogate
// escape (I-JSON, RFC 7493 Section 2.1). encoding/json already refuses NaN
// and Infinity.
func decodeRequest(data []byte) (interface{}, error) { //nolint:antislop // any JSON value; coverageRequest checks its shape
	if !utf8.Valid(data) {
		return nil, errRequestJSON
	}
	var value interface{}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errRequestJSON
	}
	if repeatsMember(json.NewDecoder(bytes.NewReader(data))) || unpairedSurrogate(data) {
		return nil, errRequestJSON
	}
	return value, nil
}

// repeatsMember walks one already-valid JSON value and reports whether any
// object in it names a member twice. A token it cannot read counts as a
// repeat, so the walk never passes a value it did not finish.
func repeatsMember(decoder *json.Decoder) bool {
	decoder.UseNumber()
	type frame struct {
		object bool
		key    bool
		names  map[string]bool
	}
	var stack []*frame
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return false
		}
		if err != nil {
			return true
		}
		top := (*frame)(nil)
		if len(stack) != 0 {
			top = stack[len(stack)-1]
		}
		if top != nil && top.object && top.key {
			if name, isString := token.(string); isString {
				if top.names[name] {
					return true
				}
				top.names[name] = true
				top.key = false
				continue
			}
		}
		switch token {
		case json.Delim('{'):
			stack = append(stack, &frame{object: true, key: true, names: map[string]bool{}})
			continue
		case json.Delim('['):
			stack = append(stack, &frame{})
			continue
		case json.Delim('}'), json.Delim(']'):
			stack = stack[:len(stack)-1]
		}
		// A value ended: the enclosing object expects a name next.
		if len(stack) != 0 && stack[len(stack)-1].object {
			stack[len(stack)-1].key = true
		}
	}
}

// unpairedSurrogate reports whether a string in one already-valid JSON text
// holds a \u escape of a UTF-16 surrogate that is not a high surrogate
// followed at once by an escaped low one. encoding/json would read it as
// U+FFFD instead of refusing it.
func unpairedSurrogate(data []byte) bool {
	escaped := func(at int) (rune, bool) {
		if at+6 > len(data) || data[at] != '\\' || data[at+1] != 'u' {
			return 0, false
		}
		value, err := strconv.ParseUint(string(data[at+2:at+6]), 16, 16)
		return rune(value), err == nil
	}
	// In valid JSON a backslash occurs only inside a string, so no string
	// boundary needs tracking.
	for i := 0; i < len(data); i++ {
		if data[i] != '\\' {
			continue
		}
		r, ok := escaped(i)
		switch {
		case !ok:
			i++ // a one-character escape such as \" or \\
		case utf16.IsSurrogate(r) && r < 0xdc00:
			low, lowOK := escaped(i + 6)
			if !lowOK || low < 0xdc00 || low > 0xdfff {
				return true
			}
			i += 11
		case utf16.IsSurrogate(r):
			return true
		default:
			i += 5
		}
	}
	return false
}

func coverageConsistency(coverage coverageMember, recordIDs []string, recordCategories map[string]*string) string {
	if recordCategories == nil {
		return CoverageNotChecked
	}
	carried := map[string]bool{}
	for _, id := range recordIDs {
		category, assigned := recordCategories[id]
		if !assigned {
			return CoverageNotChecked // a record the caller could not assign could be in any category
		}
		if category != nil {
			carried[*category] = true
		}
	}
	for name, status := range coverage.statuses {
		if (status == "ABSENT" || status == "WITHHELD") && carried[name] {
			return CoverageFail
		}
	}
	return CoveragePass
}
