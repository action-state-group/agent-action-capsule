// SPDX-License-Identifier: BSD-3-Clause
package canonical_test

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
)

// Reference implementation frozen from agent-action-capsule main (8309b817),
// used as the differential oracle for go/canonical optimizations.

func refIsFloat(n json.Number) bool {
	s := n.String()
	for _, c := range s {
		if c == '.' || c == 'e' || c == 'E' {
			return true
		}
	}
	return false
}

func refIsUnsafeInt(n json.Number) bool {
	s := n.String()
	if len(s) > 0 && s[0] == '-' {
		s = s[1:]
	}
	if len(s) > 16 {
		return true
	}
	if len(s) < 16 {
		return false
	}
	return s > "9007199254740991"
}

func refCompareUTF16Cmp(a, b string) int {
	return slices.Compare(utf16.Encode([]rune(a)), utf16.Encode([]rune(b)))
}

func refJCSString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, ch := range s {
		switch ch {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\t':
			b.WriteString(`\t`)
		case '\n':
			b.WriteString(`\n`)
		case '\f':
			b.WriteString(`\f`)
		case '\r':
			b.WriteString(`\r`)
		default:
			if ch < 0x20 {
				fmt.Fprintf(&b, `\u%04x`, ch)
			} else {
				b.WriteRune(ch)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

func refBreaksLine(r rune) bool { return unicode.IsControl(r) || r == 0x2028 || r == 0x2029 }

func refKeyStep(key string) string {
	if key != "" && !strings.ContainsFunc(key, func(r rune) bool {
		return refBreaksLine(r) || strings.ContainsRune(`.[]"\`, r)
	}) {
		return "." + key
	}
	var quoted strings.Builder
	for _, r := range refJCSString(key) {
		if refBreaksLine(r) {
			fmt.Fprintf(&quoted, `\u%04x`, r)
		} else {
			quoted.WriteRune(r)
		}
	}
	return "[" + quoted.String() + "]"
}

func refUnder(err error, step string) error {
	switch e := err.(type) {
	case *canonical.FloatError:
		e.Path = step + e.Path
	case *canonical.UnsafeIntError:
		e.Path = step + e.Path
	}
	return err
}

func refTooDeep(value interface{}) bool {
	type frame struct {
		members []interface{}
		next    int
	}
	stack := []frame{{members: []interface{}{value}}}
	for len(stack) != 0 {
		top := &stack[len(stack)-1]
		if top.next == len(top.members) {
			stack = stack[:len(stack)-1]
			continue
		}
		member := top.members[top.next]
		top.next++
		switch node := member.(type) {
		case map[string]interface{}:
			if len(stack) > canonical.MaxNestingDepth {
				return true
			}
			members := make([]interface{}, 0, len(node))
			for _, m := range node {
				members = append(members, m)
			}
			stack = append(stack, frame{members: members})
		case []interface{}:
			if len(stack) > canonical.MaxNestingDepth {
				return true
			}
			stack = append(stack, frame{members: node})
		}
	}
	return false
}

func refJCSValue(v interface{}) (string, error) {
	if v == nil {
		return "null", nil
	}
	switch tv := v.(type) {
	case bool:
		if tv {
			return "true", nil
		}
		return "false", nil
	case string:
		return refJCSString(tv), nil
	case json.Number:
		if refIsFloat(tv) {
			return "", &canonical.FloatError{Path: ""}
		}
		if refIsUnsafeInt(tv) {
			return "", &canonical.UnsafeIntError{Path: ""}
		}
		if tv.String() == "-0" {
			return "0", nil
		}
		return tv.String(), nil
	case []interface{}:
		parts := make([]string, len(tv))
		for i, x := range tv {
			s, err := refJCSValue(x)
			if err != nil {
				return "", refUnder(err, "["+strconv.Itoa(i)+"]")
			}
			parts[i] = s
		}
		return "[" + strings.Join(parts, ",") + "]", nil
	case map[string]interface{}:
		keys := make([]string, 0, len(tv))
		for k := range tv {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, refCompareUTF16Cmp)
		parts := make([]string, len(keys))
		for i, k := range keys {
			vs, err := refJCSValue(tv[k])
			if err != nil {
				return "", refUnder(err, refKeyStep(k))
			}
			parts[i] = refJCSString(k) + ":" + vs
		}
		return "{" + strings.Join(parts, ",") + "}", nil
	default:
		return "", fmt.Errorf("unsupported type %T in JCS serialization", v)
	}
}

func refJCS(v interface{}) ([]byte, error) {
	if refTooDeep(v) {
		return nil, fmt.Errorf("value is nested too deeply or contains itself")
	}
	s, err := refJCSValue(v)
	if err != nil {
		return nil, refUnder(err, "$")
	}
	return []byte(s), nil
}

func refJSONDigestUnder(v interface{}, alg string) (string, error) {
	b, err := refJCS(v)
	if err != nil {
		return "", err
	}
	switch alg {
	case canonical.DigestAlgSHA256:
		h := sha256.Sum256(b)
		return hex.EncodeToString(h[:]), nil
	case canonical.DigestAlgSHA384:
		h := sha512.Sum384(b)
		return hex.EncodeToString(h[:]), nil
	}
	return "", &canonical.DigestAlgError{Value: alg}
}

func refComputeCapsuleID(capsule map[string]interface{}) (string, error) {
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
	if algorithm != canonical.CanonicalizationJCS {
		return "", fmt.Errorf("unsupported canonicalization_id %q", algorithm)
	}
	digestAlg, err := canonical.DigestAlg(capsule)
	if err != nil {
		return "", err
	}
	clean := make(map[string]interface{})
	for k, v := range capsule {
		if k == "capsule_id" || canonical.LocalOnlyFields[k] {
			continue
		}
		clean[k] = v
	}
	return refJSONDigestUnder(clean, digestAlg)
}

func assertSameError(t *testing.T, label string, want, got error) {
	t.Helper()
	if want == nil && got == nil {
		return
	}
	if (want == nil) != (got == nil) {
		t.Fatalf("%s error presence mismatch: got %v, want %v", label, got, want)
	}
	if want.Error() != got.Error() {
		t.Fatalf("%s error text mismatch:\ngot:  %q\nwant: %q", label, got.Error(), want.Error())
	}
	var wf, gf *canonical.FloatError
	if errors.As(want, &wf) != errors.As(got, &gf) {
		t.Fatalf("%s FloatError type mismatch: got %T, want %T", label, got, want)
	}
	if wf != nil && wf.Path != gf.Path {
		t.Fatalf("%s FloatError.Path mismatch: got %q, want %q", label, gf.Path, wf.Path)
	}
	var wu, gu *canonical.UnsafeIntError
	if errors.As(want, &wu) != errors.As(got, &gu) {
		t.Fatalf("%s UnsafeIntError type mismatch: got %T, want %T", label, got, want)
	}
	if wu != nil && wu.Path != gu.Path {
		t.Fatalf("%s UnsafeIntError.Path mismatch: got %q, want %q", label, gu.Path, wu.Path)
	}
	var wd, gd *canonical.DigestAlgError
	if errors.As(want, &wd) != errors.As(got, &gd) {
		t.Fatalf("%s DigestAlgError type mismatch: got %T, want %T", label, got, want)
	}
}

func assertCanonEquivalent(t *testing.T, label string, v interface{}) {
	t.Helper()

	if got, want := canonical.TooDeep(v), refTooDeep(v); got != want {
		t.Fatalf("%s: TooDeep mismatch: got %v, want %v", label, got, want)
	}

	wantJCS, wantErr := refJCS(v)
	gotJCS, gotErr := canonical.JCS(v)
	assertSameError(t, label+" JCS", wantErr, gotErr)
	if wantErr == nil && !bytes.Equal(gotJCS, wantJCS) {
		t.Fatalf("%s: JCS bytes mismatch:\ngot:  %q\nwant: %q", label, gotJCS, wantJCS)
	}

	wantD256, wantErr256 := refJSONDigestUnder(v, canonical.DigestAlgSHA256)
	gotD256, gotErr256 := canonical.JSONDigest(v)
	assertSameError(t, label+" JSONDigest", wantErr256, gotErr256)
	if wantErr256 == nil && gotD256 != wantD256 {
		t.Fatalf("%s: JSONDigest mismatch: got %s, want %s", label, gotD256, wantD256)
	}

	wantD384, wantErr384 := refJSONDigestUnder(v, canonical.DigestAlgSHA384)
	gotD384, gotErr384 := canonical.JSONDigestUnder(v, canonical.DigestAlgSHA384)
	assertSameError(t, label+" JSONDigestUnder(SHA-384)", wantErr384, gotErr384)
	if wantErr384 == nil && gotD384 != wantD384 {
		t.Fatalf("%s: JSONDigestUnder(SHA-384) mismatch: got %s, want %s", label, gotD384, wantD384)
	}

	wantBadAlg, wantErrBadAlg := refJSONDigestUnder(v, "SHA-512")
	gotBadAlg, gotErrBadAlg := canonical.JSONDigestUnder(v, "SHA-512")
	assertSameError(t, label+" JSONDigestUnder(SHA-512)", wantErrBadAlg, gotErrBadAlg)
	if wantErrBadAlg == nil && gotBadAlg != wantBadAlg {
		t.Fatalf("%s: JSONDigestUnder(SHA-512) mismatch: got %s, want %s", label, gotBadAlg, wantBadAlg)
	}

	if m, ok := v.(map[string]interface{}); ok {
		wantID, wantIDErr := refComputeCapsuleID(m)
		gotID, gotIDErr := canonical.ComputeCapsuleID(m)
		assertSameError(t, label+" ComputeCapsuleID", wantIDErr, gotIDErr)
		if wantIDErr == nil && gotID != wantID {
			t.Fatalf("%s: ComputeCapsuleID mismatch: got %s, want %s", label, gotID, wantID)
		}
	}
}

func buildNested(depth int, alternating bool, leaf interface{}) interface{} {
	v := leaf
	for i := 0; i < depth; i++ {
		if alternating && i%2 == 1 {
			v = map[string]interface{}{"k": v}
		} else {
			v = []interface{}{v}
		}
	}
	return v
}

// TestDifferentialAllVectors runs the reference and current implementations
// over every JSON vector under vectors/ and the capsule-emit JSONL fixture,
// plus hand-crafted boundary, unicode, error-precedence, and cycle inputs.
func TestDifferentialAllVectors(t *testing.T) {
	t.Run("all repository vectors", func(t *testing.T) {
		root := filepath.Join("..", "..", "vectors")
		fileCount := 0
		nodeCount := 0
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || filepath.Ext(path) != ".json" {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			dec := json.NewDecoder(bytes.NewReader(data))
			dec.UseNumber()
			var v interface{}
			if err := dec.Decode(&v); err != nil {
				return nil // intentional invalid-JSON negative vectors
			}
			fileCount++
			rel, _ := filepath.Rel(root, path)
			var walk func(cur interface{}, label string, depth int)
			walk = func(cur interface{}, label string, depth int) {
				nodeCount++
				assertCanonEquivalent(t, label, cur)
				if depth >= 6 {
					return
				}
				switch x := cur.(type) {
				case map[string]interface{}:
					ks := make([]string, 0, len(x))
					for k := range x {
						ks = append(ks, k)
					}
					slices.SortFunc(ks, cmp.Compare)
					for _, k := range ks {
						walk(x[k], label+"."+k, depth+1)
					}
				case []interface{}:
					for i, elem := range x {
						if i >= 8 {
							break
						}
						walk(elem, fmt.Sprintf("%s[%d]", label, i), depth+1)
					}
				}
			}
			walk(v, rel, 0)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if fileCount < 800 {
			t.Fatalf("expected >= 800 vector JSON files, checked only %d", fileCount)
		}
		t.Logf("verified %d vector JSON files (%d nodes)", fileCount, nodeCount)
	})

	t.Run("capsule-emit ledger jsonl", func(t *testing.T) {
		p := filepath.Join("..", "..", "python", "tests", "fixtures", "capsule_emit_ledger.jsonl")
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		s := bufio.NewScanner(f)
		s.Buffer(make([]byte, 0, 1024*1024), 1024*1024)
		i := 0
		for s.Scan() {
			line := strings.TrimSpace(s.Text())
			if line == "" {
				continue
			}
			dec := json.NewDecoder(strings.NewReader(line))
			dec.UseNumber()
			var v interface{}
			if err := dec.Decode(&v); err != nil {
				t.Fatal(err)
			}
			assertCanonEquivalent(t, fmt.Sprintf("ledger[%d]", i), v)
			i++
		}
		if err := s.Err(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("hand-crafted edge cases and error precedence", func(t *testing.T) {
		var allCtrl strings.Builder
		for r := rune(0); r < 0x20; r++ {
			allCtrl.WriteRune(r)
		}
		allCtrl.WriteString(`"\</>&` + "\x7f\u0080\u009b\u2028\u2029\uD7FF\U00010000\U0001F600\U00010FFFF\uE000\uFFFD\uFFFF")

		mapCycle := map[string]interface{}{}
		mapCycle["self"] = mapCycle
		sliceCycle := []interface{}{nil}
		sliceCycle[0] = sliceCycle
		deep128 := buildNested(canonical.MaxNestingDepth, true, json.Number("1"))
		deep129 := buildNested(canonical.MaxNestingDepth+1, true, json.Number("1"))

		cases := map[string]interface{}{
			"nil":                     nil,
			"bool-true":               true,
			"bool-false":              false,
			"empty-string":            "",
			"all-ctrl-and-unicode":    allCtrl.String(),
			"invalid-utf8":            "a\x80\xff\xc2\xe0\xa0\xf0\x90\x80\xed\xa0\x80\xed\xb0\x80b",
			"num-zero":                json.Number("0"),
			"num-neg-zero":            json.Number("-0"),
			"num-max-safe":            json.Number("9007199254740991"),
			"num-min-safe":            json.Number("-9007199254740991"),
			"num-unsafe-pos":          json.Number("9007199254740992"),
			"num-unsafe-neg":          json.Number("-9007199254740992"),
			"num-huge":                json.Number("99999999999999999999"),
			"num-float-dot":           json.Number("1.0"),
			"num-float-exp":           json.Number("1e3"),
			"num-float-neg-exp":       json.Number("-1E-2"),
			"unsupported-int":         42,
			"unsupported-float64":     1.5,
			"empty-slice":             []interface{}{},
			"nil-slice":               []interface{}(nil),
			"empty-map":               map[string]interface{}{},
			"nil-map":                 map[string]interface{}(nil),
			"depth-128":               deep128,
			"depth-129":               deep129,
			"map-cycle":               mapCycle,
			"slice-cycle":             sliceCycle,
			"float-before-deep129":    map[string]interface{}{"a": json.Number("1.5"), "z": deep129},
			"float-before-cycle":      map[string]interface{}{"a": json.Number("1.5"), "z": mapCycle},
			"unsafe-before-deep129":   map[string]interface{}{"a": json.Number("9007199254740992"), "z": deep129},
			"unsupp-before-deep129":   map[string]interface{}{"a": 42, "z": deep129},
			"slice-float-before-deep": []interface{}{json.Number("1.5"), deep129},
			"unsafe-before-float":     map[string]interface{}{"b": json.Number("1.5"), "a": json.Number("9007199254740992")},
			"special-path-keys": map[string]interface{}{
				"":               json.Number("1"),
				"a.b":            json.Number("2"),
				"a[0]":           json.Number("3"),
				"a\nb\x1b\u009b": json.Number("1.5"),
				"z\u2028\u2029":  json.Number("4"),
			},
			"utf16-order-and-invalid-utf8-keys": map[string]interface{}{
				"\uFFFF":        "max",
				"\uE000":        "pua",
				"\U0001F600":    "emoji",
				"\uD7FF":        "low",
				"a\xff":         "bad1",
				"a\xed\xa0\x80": "bad2",
				"a":             "ascii",
			},
			"capsule-local-only-with-float-and-cycle": map[string]interface{}{
				"format_version":      "4",
				"canonicalization_id": "jcs",
				"capsule_id":          json.Number("1.5"),
				"signature":           mapCycle,
				"key_id":              42,
				"payload":             map[string]interface{}{"k": "v", "n": json.Number("-0")},
			},
			"capsule-sha384": map[string]interface{}{
				"format_version":      "4",
				"canonicalization_id": "jcs",
				"digest_alg":          "SHA-384",
				"signature":           "ignored",
				"key_id":              "ignored",
				"capsule_id":          "ignored",
				"payload":             []interface{}{json.Number("1"), true, nil, "é"},
			},
			"capsule-explicit-sha256-refused": map[string]interface{}{
				"format_version":      "4",
				"canonicalization_id": "jcs",
				"digest_alg":          "SHA-256",
			},
			"capsule-deep129-in-payload": map[string]interface{}{
				"format_version":      "4",
				"canonicalization_id": "jcs",
				"payload":             deep129,
			},
			"capsule-float-before-deep129": map[string]interface{}{
				"format_version":      "4",
				"canonicalization_id": "jcs",
				"a":                   json.Number("1.5"),
				"z":                   deep129,
			},
			"oversized-70k-string": strings.Repeat("x", 70_000),
		}
		for name, val := range cases {
			t.Run(name, func(t *testing.T) {
				assertCanonEquivalent(t, name, val)
			})
		}
	})
}

// TestConcurrentJCSAndDigest checks pool safety and zero slice aliasing under -race.
func TestConcurrentJCSAndDigest(t *testing.T) {
	dec := json.NewDecoder(strings.NewReader(smallNestedBenchJSON))
	dec.UseNumber()
	var base interface{}
	if err := dec.Decode(&base); err != nil {
		t.Fatal(err)
	}
	wantJCS, err := refJCS(base)
	if err != nil {
		t.Fatal(err)
	}
	wantDig, err := refJSONDigestUnder(base, canonical.DigestAlgSHA256)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var kept [][]byte
			for i := 0; i < 200; i++ {
				b, err := canonical.JCS(base)
				if err != nil {
					t.Errorf("JCS error: %v", err)
					return
				}
				if !bytes.Equal(b, wantJCS) {
					t.Errorf("JCS mismatch: %q vs %q", b, wantJCS)
					return
				}
				// Mutate returned slice to prove it is not aliased to a pooled buffer.
				if len(b) > 0 {
					b[0] = 'X'
				}
				kept = append(kept, b)

				d, err := canonical.JSONDigest(base)
				if err != nil || d != wantDig {
					t.Errorf("JSONDigest = (%q, %v), want %q", d, err, wantDig)
					return
				}
			}
			_ = kept
		}()
	}
	wg.Wait()
}

// buildFuzzTree deterministically constructs arbitrary Go value trees from
// fuzz bytes, including invalid UTF-8 strings/keys, floats, unsafe ints, -0,
// unsupported Go types, capsule-shaped maps, and deep nesting up to 132.
func buildFuzzTree(data []byte) interface{} {
	pos := 0
	next := func() byte {
		if pos >= len(data) {
			return 0
		}
		b := data[pos]
		pos++
		return b
	}
	nextStr := func() string {
		n := int(next() % 12)
		if pos+n > len(data) {
			n = len(data) - pos
		}
		raw := data[pos : pos+n]
		pos += n
		if len(raw) > 0 && raw[0]&0x80 != 0 && !utf8.Valid(raw) {
			return string(raw)
		}
		return string(raw)
	}
	var build func(depth int) interface{}
	build = func(depth int) interface{} {
		if depth >= 132 || pos >= len(data) {
			return nil
		}
		tag := next() % 11
		switch tag {
		case 0:
			return nil
		case 1:
			return next()%2 == 0
		case 2:
			return nextStr()
		case 3:
			// Safe, unsafe, negative-zero, or float json.Number.
			switch next() % 8 {
			case 0:
				return json.Number("-0")
			case 1:
				return json.Number("0")
			case 2:
				return json.Number("9007199254740991")
			case 3:
				return json.Number("-9007199254740991")
			case 4:
				return json.Number("9007199254740992")
			case 5:
				return json.Number("-9007199254740992")
			case 6:
				return json.Number("1.5")
			default:
				return json.Number(strconv.FormatInt(int64(int8(next())), 10))
			}
		case 4:
			n := int(next() % 5)
			out := make([]interface{}, n)
			for i := range n {
				out[i] = build(depth + 1)
			}
			return out
		case 5, 6:
			n := int(next() % 6)
			m := make(map[string]interface{}, n)
			for range n {
				k := nextStr()
				v := build(depth + 1)
				// Skip distinct invalid-UTF-8 keys that collide after U+FFFD
				// decoding: Go map iteration is randomized and both main and
				// the optimized sort order by UTF-16 code units, so two
				// distinct keys with equal UTF-16 sequences are nondeterministic
				// even in refJCS on main.
				collides := false
				for existing := range m {
					if existing != k && refCompareUTF16Cmp(k, existing) == 0 {
						collides = true
						break
					}
				}
				if !collides {
					m[k] = v
				}
			}
			return m
		case 7:
			// Deeply nested chain around the 128 boundary.
			d := 126 + int(next()%5) // 126..130
			return buildNested(d, next()%2 == 0, build(depth+1))
		case 8:
			// Capsule-shaped map to exercise ComputeCapsuleID.
			m := map[string]interface{}{
				"format_version":      "4",
				"canonicalization_id": "jcs",
				"capsule_id":          build(depth + 1),
				"signature":           build(depth + 1),
				"key_id":              build(depth + 1),
				"payload":             build(depth + 1),
			}
			if next()%3 == 0 {
				m["digest_alg"] = "SHA-384"
			}
			return m
		case 9:
			// Special UTF-16 & path-escaping keys.
			keys := []string{"", "a.b", "a[0]", "a\nb\x1b", "a\u2028", "\uD7FF", "\U0001F600", "\uE000", "\uFFFF", "x\xffy"}
			k := keys[int(next())%len(keys)]
			return map[string]interface{}{k: build(depth + 1)}
		default:
			return int(next()) // unsupported type
		}
	}
	return build(0)
}

// FuzzDifferentialJCSAndDigest fuzzes both JSON-decoded values and arbitrary
// Go trees (including invalid UTF-8, deep nesting, floats, unsafe ints, and
// capsule maps), failing on the first difference from the frozen reference.
func FuzzDifferentialJCSAndDigest(f *testing.F) {
	seeds := []string{
		`{}`,
		`[]`,
		`null`,
		`{"b":[1,true,null,"é"],"a":{"z":-3,"y":"x","nested":{"k1":100,"k2":[10,20,30]}}}`,
		`{"a":-0,"b":9007199254740991,"c":-9007199254740991}`,
		`{"a":9007199254740992}`,
		`{"a":1.5}`,
		`{"format_version":"4","canonicalization_id":"jcs","capsule_id":"x","signature":"s","key_id":"k","p":1}`,
		`{"format_version":"4","canonicalization_id":"jcs","digest_alg":"SHA-384","p":"\u0000\b\t\n\f\r\"\\"}`,
		strings.Repeat("[", 128) + "1" + strings.Repeat("]", 128),
		strings.Repeat("[", 129) + "1" + strings.Repeat("]", 129),
		"\x05\x02\x01a\x03\x06\x01z\x07\x04\x00",
		"\x08\x03\x06\x07\x04\x00\x02\x02\xff\x80\x03\x00",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var decoded interface{}
		if err := dec.Decode(&decoded); err == nil {
			assertCanonEquivalent(t, "json", decoded)
		}
		tree := buildFuzzTree(raw)
		assertCanonEquivalent(t, "tree", tree)
	})
}

// smallNestedBenchJSON is a compact mixed-type nested JSON object used to
// benchmark JCS canonicalization and SHA-256 JSONDigest throughput.
const smallNestedBenchJSON = `{"b": [1, true, null, "é"], "a": {"z": -3, "y": "x", "nested": {"k1": 100, "k2": [10, 20, 30]}}}`

var (
	smallNestedBytesSink  []byte
	smallNestedDigestSink string
)

func decodeSmallNested(b *testing.B) interface{} {
	b.Helper()
	dec := json.NewDecoder(strings.NewReader(smallNestedBenchJSON))
	dec.UseNumber()
	var v interface{}
	if err := dec.Decode(&v); err != nil {
		b.Fatal(err)
	}
	return v
}

func BenchmarkSmallNestedJSONDigest(b *testing.B) {
	v := decodeSmallNested(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		d, err := canonical.JSONDigest(v)
		if err != nil {
			b.Fatal(err)
		}
		smallNestedDigestSink = d
	}
}

func BenchmarkSmallNestedJCS(b *testing.B) {
	v := decodeSmallNested(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out, err := canonical.JCS(v)
		if err != nil {
			b.Fatal(err)
		}
		smallNestedBytesSink = out
	}
}

func BenchmarkComputeCapsuleID(b *testing.B) {
	m := map[string]interface{}{
		"format_version":      "4",
		"canonicalization_id": "jcs",
		"capsule_id":          "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"signature":           "deadbeef",
		"key_id":              "k1",
		"action_id":           "act-1",
		"action_type":         "tool_call",
		"timestamp":           "2026-12-27T00:00:00Z",
		"payload":             decodeSmallNested(b),
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		id, err := canonical.ComputeCapsuleID(m)
		if err != nil {
			b.Fatal(err)
		}
		smallNestedDigestSink = id
	}
}
