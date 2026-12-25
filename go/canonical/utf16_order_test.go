// SPDX-License-Identifier: BSD-3-Clause
package canonical

import (
	"cmp"
	"encoding/json"
	"slices"
	"testing"
	"unicode/utf16"
	"unicode/utf8"
)

// oracleCompareUTF16 preserves the original allocating utf16.Encode([]rune(s))
// comparator as the reference oracle for compareUTF16Cmp.
func oracleCompareUTF16(a, b string) int {
	au := utf16.Encode([]rune(a))
	bu := utf16.Encode([]rune(b))
	for i := 0; i < len(au) && i < len(bu); i++ {
		if au[i] != bu[i] {
			return cmp.Compare(au[i], bu[i])
		}
	}
	return cmp.Compare(len(au), len(bu))
}

var (
	cmpSink         int
	benchKeysSink   []string
	benchDigestSink string

	allocTestPairs = []struct {
		name string
		a, b string
	}{
		{name: "ascii_diff", a: "canonicalization_id", b: "canonicalization_version"},
		{name: "ascii_equal", a: "format_version", b: "format_version"},
		{name: "ascii_prefix", a: "chain", b: "chain_id"},
		{name: "astral_low_surr", a: "prefix_\U0001F600_a", b: "prefix_\U0001F601_a"},
		{name: "astral_vs_bmp_high", a: "prefix_\U0010FFFF", b: "prefix_\uE000"},
		{name: "invalid_lone", a: "\x80", b: "\xff"},
		{name: "invalid_cesu8", a: "\xed\xa0\x80", b: "\U00010000"},
		{name: "ascii_then_invalid", a: "key_\x80", b: "key_\uE000"},
	}
)

var utf16OrderCorpus = []string{
	// Empty, NUL, and ASCII prefixes.
	"",
	"\x00",
	"\x00a",
	"\x00\U00010000",
	"\x00\x80",
	"\r",
	" ",
	"1",
	"10",
	"A",
	"a",
	"a\x00",
	"a\x00\x80",
	"a\x80",
	"a\x80b",
	"a\xff",
	"ab",
	"ab\xed\xa0\x80",
	"prefix_",
	"prefix_a",
	"prefix_\uD7FF",
	"prefix_\U00010000",
	"prefix_\U00010001",
	"prefix_\U0010FFFE",
	"prefix_\U0010FFFF",
	"prefix_\uE000",
	"prefix_\uFFFD",
	"prefix_\uFFFF",
	// RFC 8785 §3.2.3 sorting vector and BMP/astral boundary points.
	"\u007f",
	"\u0080",
	"\u00f6",
	"€",
	"\uD7FF",
	"\uD7FF\uD7FF",
	"\U00010000",
	"\U00010000a",
	"\U00010000\U00010000",
	"\U00010001",
	"\U00010400",
	"😀", // U+1F600 (\ud83d\ude00)
	"\U0001F600a",
	"\U0001F601",
	"\U0010FFFE",
	"\U0010FFFF",
	"\uE000",
	"\ufb33",
	"\uFFFD",
	"\uFFFD\uFFFD",
	"\uFFFD\uFFFD\uFFFD",
	"\uFFFF",
	// Invalid UTF-8 sequences, overlongs, CESU-8 surrogates, and truncations.
	"\x80",
	"\xbf",
	"\xc0\xaf",
	"\xc1\xbf",
	"\xc2",
	"\xe0\x80\xaf",
	"\xe2\x82",
	"\xed\xa0\x80",
	"\xed\xa0\xbd",
	"\xed\xa0\xbd\xed\xb8\x80",
	"\xed\xbf\xbf",
	"\xf0\x80\x80\xaf",
	"\xf0\x9f\x98",
	"\xf4\x90\x80\x80",
	"\xf5\x80\x80\x80",
	"\xfe",
	"\xff",
}

func assertStrictOrder(t *testing.T, name string, want []string) {
	t.Helper()
	for i := 0; i < len(want); i++ {
		for j := i + 1; j < len(want); j++ {
			if got := compareUTF16Cmp(want[i], want[j]); got != -1 {
				t.Errorf("%s: compareUTF16Cmp(%q, %q) = %d, want -1", name, want[i], want[j], got)
			}
			if got := oracleCompareUTF16(want[i], want[j]); got != -1 {
				t.Errorf("%s: oracleCompareUTF16(%q, %q) = %d, want -1", name, want[i], want[j], got)
			}
			if got := compareUTF16Cmp(want[j], want[i]); got != 1 {
				t.Errorf("%s: compareUTF16Cmp(%q, %q) = %d, want 1", name, want[j], want[i], got)
			}
		}
	}
	m := make(map[string]interface{}, len(want))
	for _, k := range want {
		m[k] = nil
	}
	got := sortedKeys(m)
	if !slices.Equal(got, want) {
		t.Errorf("%s: sortedKeys = %q, want %q", name, got, want)
	}
}

func TestCompareUTF16OrderMatchesOracle(t *testing.T) {
	// RFC 8785 §3.2.3 sorting vector (\ud83d\ude00 is U+1F600 "😀").
	assertStrictOrder(t, "rfc8785_3_2_3", []string{
		"\r",
		"1",
		"\u0080",
		"\u00f6",
		"€",
		"😀",
		"\ufb33",
	})

	// Exact UTF-8 vs UTF-16 inversion boundary:
	// BMP < 0xD800 < astral 0x10000..0x10FFFF < BMP 0xE000..0xFFFF.
	if got := []rune("\U0010FFFE"); len(got) != 1 || got[0] != 0x10FFFE {
		t.Fatalf("expected single rune U+10FFFE, got %U", got)
	}
	if got := []rune("\U0010FFFF"); len(got) != 1 || got[0] != 0x10FFFF {
		t.Fatalf("expected single rune U+10FFFF, got %U", got)
	}
	assertStrictOrder(t, "utf8_utf16_inversion", []string{
		"\uD7FF",
		"\U00010000",
		"\U0010FFFE",
		"\U0010FFFF",
		"\uE000",
		"\uFFFD",
		"\uFFFF",
	})

	// Astral prefix collisions and CESU-8 surrogates (each invalid byte -> 0xFFFD).
	assertStrictOrder(t, "astral_prefix_collisions", []string{
		"\U00010000",
		"\U00010000a",
		"\U00010000\U00010000",
		"\U00010001",
		"\U00010400",
		"\U0001F600",
		"\U0001F600a",
		"\U0001F601",
		"\uFFFD",
		"\xed\xa0\x80", // 3 invalid bytes -> [0xFFFD, 0xFFFD, 0xFFFD]
		"\uFFFF",
	})

	// Invalid UTF-8 sequences matching utf16.Encode([]rune(s)) -> 0xFFFD per byte.
	for _, s := range []string{
		"\x80", "\xbf", "\xc0\xaf", "\xc1\xbf", "\xe0\x80\xaf",
		"\xed\xa0\x80", "\xed\xa0\xbd", "\xed\xa0\xbd\xed\xb8\x80", "\xed\xbf\xbf",
		"\xf0\x80\x80\xaf", "\xf4\x90\x80\x80", "\xf5\x80\x80\x80", "\xfe", "\xff",
		"\xc2", "\xe2\x82", "\xf0\x9f\x98",
		"a\x80", "a\xff", "ab\xed\xa0\x80", "a\x80b", "a\x00\x80",
	} {
		if utf8.ValidString(s) {
			t.Fatalf("expected invalid UTF-8 sample %x to be invalid", s)
		}
	}

	// All-pairs oracle agreement, reflexivity, and antisymmetry.
	for i, a := range utf16OrderCorpus {
		if got := compareUTF16Cmp(a, a); got != 0 {
			t.Fatalf("reflexivity failed: compareUTF16Cmp(%q, %q) = %d", a, a, got)
		}
		for j, b := range utf16OrderCorpus {
			got := compareUTF16Cmp(a, b)
			want := oracleCompareUTF16(a, b)
			if got != want {
				t.Fatalf("pair (%d,%d) (%x, %x): got %d, want %d", i, j, a, b, got, want)
			}
			rev := compareUTF16Cmp(b, a)
			if rev != -got {
				t.Fatalf("antisymmetry failed for (%x, %x): cmp(a,b)=%d cmp(b,a)=%d", a, b, got, rev)
			}
		}
	}

	// Transitivity across all triples in the corpus.
	for _, a := range utf16OrderCorpus {
		for _, b := range utf16OrderCorpus {
			ab := compareUTF16Cmp(a, b)
			if ab > 0 {
				continue
			}
			for _, c := range utf16OrderCorpus {
				bc := compareUTF16Cmp(b, c)
				if bc > 0 {
					continue
				}
				ac := compareUTF16Cmp(a, c)
				if ac > 0 || ((ab < 0 || bc < 0) && ac >= 0) {
					t.Fatalf("transitivity failed: (%x,%x)=%d (%x,%x)=%d (%x,%x)=%d", a, b, ab, b, c, bc, a, c, ac)
				}
			}
		}
	}

	// Exact sortedKeys slice equality on all valid-UTF-8 (injective) keys.
	validMap := make(map[string]interface{})
	var validWant []string
	for _, s := range utf16OrderCorpus {
		if utf8.ValidString(s) {
			if _, seen := validMap[s]; !seen {
				validMap[s] = nil
				validWant = append(validWant, s)
			}
		}
	}
	slices.SortFunc(validWant, oracleCompareUTF16)
	validGot := sortedKeys(validMap)
	if !slices.Equal(validGot, validWant) {
		t.Fatalf("sortedKeys(valid) = %q, want %q", validGot, validWant)
	}

	// Full corpus (including invalid UTF-8 keys that tie at 0xFFFD):
	// verify identical sorted UTF-16 code-unit sequences.
	fullMap := make(map[string]interface{}, len(utf16OrderCorpus))
	var fullWant []string
	for _, s := range utf16OrderCorpus {
		if _, seen := fullMap[s]; !seen {
			fullMap[s] = nil
			fullWant = append(fullWant, s)
		}
	}
	slices.SortFunc(fullWant, oracleCompareUTF16)
	fullGot := sortedKeys(fullMap)
	if len(fullGot) != len(fullWant) {
		t.Fatalf("sortedKeys(full) len = %d, want %d", len(fullGot), len(fullWant))
	}
	for i := range fullGot {
		if oracleCompareUTF16(fullGot[i], fullWant[i]) != 0 {
			t.Fatalf("sortedKeys(full)[%d] = %x, want UTF-16 equivalent of %x", i, fullGot[i], fullWant[i])
		}
	}

	// Zero heap allocations for compareUTF16Cmp across ASCII, astral, and invalid UTF-8 pairs.
	for _, p := range allocTestPairs {
		t.Run("zero_alloc/"+p.name, func(t *testing.T) {
			a, b := p.a, p.b
			allocs := testing.AllocsPerRun(1000, func() {
				cmpSink = compareUTF16Cmp(a, b)
			})
			if allocs != 0 {
				t.Fatalf("compareUTF16Cmp(%x, %x) allocated %v times/run, want 0", a, b, allocs)
			}
		})
	}
}

func FuzzCompareUTF16Order(f *testing.F) {
	seeds := [][2]string{
		{"", ""},
		{"", "\x00"},
		{"\x00a", "\x00\U00010000"},
		{"\r", "1"},
		{"€", "😀"},
		{"😀", "\ufb33"},
		{"\uD7FF", "\U00010000"},
		{"\U0010FFFE", "\U0010FFFF"},
		{"\U0010FFFF", "\uE000"},
		{"\uE000", "\uFFFD"},
		{"\uFFFD", "\uFFFF"},
		{"\U00010000", "\U00010001"},
		{"\U00010000a", "\U00010000"},
		{"\U0001F600", "\U0001F601"},
		{"\U0001F600", "\xed\xa0\xbd"},
		{"\U0001F600", "\xed\xa0\xbd\xed\xb8\x80"},
		{"\x80", "\xff"},
		{"\xc0\xaf", "\xed\xa0\x80"},
		{"\xed\xbf\xbf", "\xf4\x90\x80\x80"},
		{"\xc2", "\xe2\x82"},
		{"\xf0\x9f\x98", "a\x80"},
		{"prefix_\U0001F600_a", "prefix_\U0001F600_b"},
		{"prefix_\x80", "prefix_\uE000"},
	}
	for _, s := range seeds {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		got := compareUTF16Cmp(a, b)
		want := oracleCompareUTF16(a, b)
		if got != want {
			t.Fatalf("compareUTF16Cmp(%x, %x) = %d, want %d", a, b, got, want)
		}
		if rev := compareUTF16Cmp(b, a); rev != -got {
			t.Fatalf("antisymmetry failed for (%x, %x): cmp(a,b)=%d cmp(b,a)=%d", a, b, got, rev)
		}
	})
}

func typicalCapsuleMap() map[string]interface{} {
	return map[string]interface{}{
		"format_version":      "4",
		"canonicalization_id": CanonicalizationJCS,
		"timestamp":           "2026-12-25T00:00:00Z",
		"nonce":               "0123456789abcdef",
		"actor": map[string]interface{}{
			"id":   "agent:example-01",
			"role": "executor",
			"org":  "action-state-group",
		},
		"action": map[string]interface{}{
			"kind":       "tool_call",
			"name":       "deploy_release",
			"sequence":   json.Number("42"),
			"reversible": false,
		},
		"chain": map[string]interface{}{
			"parent_capsule_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"relation":          "confirms",
		},
		"references": []interface{}{
			map[string]interface{}{
				"kind":   "input",
				"digest": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			},
		},
		"context": map[string]interface{}{
			"env":    "staging",
			"region": "us-east-1",
		},
		"outcome":    "ok",
		"digest_alg": DigestAlgSHA384,
		"metadata":   nil,
	}
}

func nonASCIIAstralMap() map[string]interface{} {
	return map[string]interface{}{
		"\r":                    "cr",
		"1":                     "one",
		"\u0080":                "pad",
		"\u00f6":                "odiaeresis",
		"€":                     "euro",
		"😀":                     "grinning",
		"\ufb33":                "hebrew",
		"\uD7FF":                "bmp-low-max",
		"\U00010000":            "astral-min",
		"\U00010000a":           "astral-min-a",
		"\U00010001":            "astral-next",
		"\U0010FFFF":            "astral-max",
		"\uE000":                "pua-min",
		"\uFFFD":                "replacement",
		"\uFFFF":                "bmp-max",
		"prefix_€_alpha":        "p1",
		"prefix_😀_beta":         "p2",
		"prefix_\uE000_gamma":   "p3",
		"prefix_\U00010000_one": "p4",
		"prefix_\U00010001_two": "p5",
	}
}

func BenchmarkSortedKeys(b *testing.B) {
	b.Run("CapsuleMap", func(b *testing.B) {
		m := typicalCapsuleMap()
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			benchKeysSink = sortedKeys(m)
		}
	})
	b.Run("NonASCIIAstralMap", func(b *testing.B) {
		m := nonASCIIAstralMap()
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			benchKeysSink = sortedKeys(m)
		}
	})
}

func BenchmarkJSONDigest(b *testing.B) {
	m := typicalCapsuleMap()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		d, err := JSONDigest(m)
		if err != nil {
			b.Fatal(err)
		}
		benchDigestSink = d
	}
}
