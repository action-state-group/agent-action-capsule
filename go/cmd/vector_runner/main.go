// SPDX-License-Identifier: BSD-3-Clause
// Go second-runtime conformance vector runner.
//
// Loads vectors/capsule/vectors.json and asserts every case (positive, negative,
// store-level) against the same frozen expected.json manifest the Python runner
// uses. No shared code paths with the Python implementation: this is an
// independent clean-room verification.
//
// Exit 0 iff all vectors pass. Prints a per-vector PASS/FAIL report and a
// summary line suitable for inclusion in CI logs.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/registries"
	"github.com/action-state-group/agent-action-capsule/go/verify"
)

func main() {
	vectorsDir := flag.String("vectors-dir", "", "path to vectors/capsule/ directory (default: auto-locate)")
	registryPath := flag.String("registry", "", "path to a pinned REGISTRY.md (default: embedded authoritative table)")
	flag.Parse()

	vdir, err := resolveVectorsDir(*vectorsDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	regs, err := registries.Load(*registryPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error loading registries: %v\n", err)
		os.Exit(1)
	}

	manifest, err := loadManifest(filepath.Join(vdir, "vectors.json"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "error loading manifest: %v\n", err)
		os.Exit(1)
	}

	total, pass, fail := 0, 0, 0
	for _, cas := range manifest.Cases {
		name := cas.Name
		total++
		err := runCase(vdir, name, regs)
		if err != nil {
			fmt.Printf("FAIL  %s: %v\n", name, err)
			fail++
		} else {
			fmt.Printf("PASS  %s\n", name)
			pass++
		}
	}

	fmt.Printf("\n--- Go runtime: %d/%d vectors pass, %d fail ---\n", pass, total, fail)
	if fail > 0 {
		os.Exit(1)
	}
}

// manifest is the shape of vectors.json.
type manifest struct {
	Count int `json:"count"`
	Cases []struct {
		Name string `json:"name"`
		Kind string `json:"kind"`
	} `json:"cases"`
}

func loadManifest(path string) (*manifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading vectors.json: %w", err)
	}
	var m manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("parsing vectors.json: %w", err)
	}
	return &m, nil
}

// expectedSingle is the shape of a single-capsule expected.json.
type expectedSingle struct {
	OK                  bool              `json:"ok"`
	Derived             map[string]string `json:"derived"`
	CapsuleIDRecomputed *string           `json:"capsule_id_recomputed"`
	Findings            []expectedFinding `json:"findings"`

	DeclaredRetention []verify.DeclaredRetention `json:"declared_retention"`
}

// expectedCanonical is the shape of a kind=canonical expected.json.
type expectedCanonical struct {
	Kind                string  `json:"kind"`
	CapsuleIDRecomputed *string `json:"capsule_id_recomputed"`
	Exception           *string `json:"exception"`
}

// expectedStore is the shape of a store-level expected.json.
type expectedStore struct {
	Results []expectedSingle `json:"results"`
}

type expectedFinding struct {
	Check    *int   `json:"check"`
	Severity string `json:"severity"`
	Code     string `json:"code"`
}

func runCase(vdir, name string, regs map[string]map[string]bool) error {
	caseDir := filepath.Join(vdir, name)

	inputData, err := os.ReadFile(filepath.Join(caseDir, "input.json"))
	if err != nil {
		return fmt.Errorf("reading input.json: %w", err)
	}
	expectedData, err := os.ReadFile(filepath.Join(caseDir, "expected.json"))
	if err != nil {
		return fmt.Errorf("reading expected.json: %w", err)
	}

	// Peek at kind before decoding input, to dispatch canonical vectors early.
	var kindProbe struct {
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(expectedData, &kindProbe); err != nil {
		return fmt.Errorf("peeking kind in expected.json: %w", err)
	}
	if kindProbe.Kind == "canonical" {
		return runCanonicalCase(inputData, expectedData)
	}

	input, err := decodeWithNumbers(inputData)
	if err != nil {
		return fmt.Errorf("decoding input.json: %w", err)
	}

	// Dispatch: store (has "ledger" key) vs single capsule.
	if inputMap, ok := input.(map[string]interface{}); ok {
		if ledger, hasLedger := inputMap["ledger"]; hasLedger {
			return runStoreCase(ledger, expectedData, regs)
		}
	}
	return runSingleCase(input, expectedData, regs)
}

func runCanonicalCase(inputData, expectedData []byte) error {
	var exp expectedCanonical
	if err := json.Unmarshal(expectedData, &exp); err != nil {
		return fmt.Errorf("parsing expected.json (canonical): %w", err)
	}

	var inputMap map[string]interface{}
	d := json.NewDecoder(strings.NewReader(string(inputData)))
	d.UseNumber()
	if err := d.Decode(&inputMap); err != nil {
		return fmt.Errorf("decoding input.json (canonical): %w", err)
	}

	gotID, cerr := canonical.ComputeCapsuleID(inputMap)

	// Map canonical error types to the Python exception class names.
	var gotExc *string
	if cerr != nil {
		var excName string
		var float *canonical.FloatError
		var unsafeInt *canonical.UnsafeIntError
		switch {
		case errors.As(cerr, &float):
			excName = "FloatInDigestError"
		case errors.As(cerr, &unsafeInt):
			excName = "UnsafeIntegerError"
		default:
			excName = fmt.Sprintf("%T", cerr)
		}
		gotExc = &excName
	}

	var gotIDPtr *string
	if cerr == nil {
		gotIDPtr = &gotID
	}

	var errs []string
	switch {
	case gotIDPtr == nil && exp.CapsuleIDRecomputed != nil:
		errs = append(errs, fmt.Sprintf("capsule_id_recomputed: got null, expected %q", *exp.CapsuleIDRecomputed))
	case gotIDPtr != nil && exp.CapsuleIDRecomputed == nil:
		errs = append(errs, fmt.Sprintf("capsule_id_recomputed: got %q, expected null", *gotIDPtr))
	case gotIDPtr != nil && exp.CapsuleIDRecomputed != nil && *gotIDPtr != *exp.CapsuleIDRecomputed:
		errs = append(errs, fmt.Sprintf("capsule_id_recomputed: got %q, expected %q", *gotIDPtr, *exp.CapsuleIDRecomputed))
	}
	switch {
	case gotExc == nil && exp.Exception != nil:
		errs = append(errs, fmt.Sprintf("exception: got nil, expected %q", *exp.Exception))
	case gotExc != nil && exp.Exception == nil:
		errs = append(errs, fmt.Sprintf("exception: got %q, expected nil", *gotExc))
	case gotExc != nil && exp.Exception != nil && *gotExc != *exp.Exception:
		errs = append(errs, fmt.Sprintf("exception: got %q, expected %q", *gotExc, *exp.Exception))
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

func runSingleCase(input interface{}, expectedData []byte, regs map[string]map[string]bool) error {
	var exp expectedSingle
	if err := json.Unmarshal(expectedData, &exp); err != nil {
		return fmt.Errorf("parsing expected.json: %w", err)
	}

	res := verify.Verify(input, nil, regs)
	return assertSingle(res, exp)
}

func runStoreCase(ledgerRaw interface{}, expectedData []byte, regs map[string]map[string]bool) error {
	var expStore expectedStore
	if err := json.Unmarshal(expectedData, &expStore); err != nil {
		return fmt.Errorf("parsing expected.json (store): %w", err)
	}

	ledger, ok := ledgerRaw.([]interface{})
	if !ok {
		return fmt.Errorf("ledger is not an array")
	}

	results := verify.VerifyStore(ledger, regs)
	if len(results) != len(expStore.Results) {
		return fmt.Errorf("result count mismatch: got %d, expected %d", len(results), len(expStore.Results))
	}
	for i, res := range results {
		if err := assertSingle(res, expStore.Results[i]); err != nil {
			return fmt.Errorf("capsule[%d]: %w", i, err)
		}
	}
	return nil
}

func assertSingle(res verify.VerificationResult, exp expectedSingle) error {
	var errs []string

	if res.OK != exp.OK {
		errs = append(errs, fmt.Sprintf("ok: got %v, expected %v", res.OK, exp.OK))
	}

	// Compare derived assurance.
	if len(res.Assurance) != len(exp.Derived) {
		errs = append(errs, fmt.Sprintf("assurance key count: got %d, expected %d", len(res.Assurance), len(exp.Derived)))
	} else {
		for k, v := range exp.Derived {
			if res.Assurance[k] != v {
				errs = append(errs, fmt.Sprintf("assurance.%s: got %q, expected %q", k, res.Assurance[k], v))
			}
		}
	}

	// Compare capsule_id_recomputed.
	switch {
	case res.CapsuleID == nil && exp.CapsuleIDRecomputed != nil:
		errs = append(errs, fmt.Sprintf("capsule_id_recomputed: got null, expected %q", *exp.CapsuleIDRecomputed))
	case res.CapsuleID != nil && exp.CapsuleIDRecomputed == nil:
		errs = append(errs, fmt.Sprintf("capsule_id_recomputed: got %q, expected null", *res.CapsuleID))
	case res.CapsuleID != nil && exp.CapsuleIDRecomputed != nil && *res.CapsuleID != *exp.CapsuleIDRecomputed:
		errs = append(errs, fmt.Sprintf("capsule_id_recomputed: got %q, expected %q", *res.CapsuleID, *exp.CapsuleIDRecomputed))
	}

	gotDeclared, _ := json.Marshal(res.DeclaredRetention)
	wantDeclared, _ := json.Marshal(exp.DeclaredRetention)
	if string(gotDeclared) != string(wantDeclared) {
		errs = append(errs, fmt.Sprintf("declared_retention: got %s, expected %s", gotDeclared, wantDeclared))
	}

	// Compare findings as (check, severity, code) tuples in order.
	got := findingKeys(res.Findings)
	want := expectedFindingKeys(exp.Findings)
	if !stringSliceEqual(got, want) {
		errs = append(errs, fmt.Sprintf("findings mismatch:\n  got:  %v\n  want: %v", got, want))
	}

	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

// findingKey returns a canonical (check,severity,code) string for a Finding.
func findingKey(f verify.Finding) string {
	check := "null"
	if f.Check != nil {
		check = fmt.Sprintf("%d", *f.Check)
	}
	return fmt.Sprintf("(%s,%s,%s)", check, f.Severity, f.Code)
}

func findingKeys(fs []verify.Finding) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = findingKey(f)
	}
	return out
}

func expectedFindingKeys(fs []expectedFinding) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		check := "null"
		if f.Check != nil {
			check = fmt.Sprintf("%d", *f.Check)
		}
		out[i] = fmt.Sprintf("(%s,%s,%s)", check, f.Severity, f.Code)
	}
	return out
}

func stringSliceEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// decodeWithNumbers decodes JSON preserving integers as json.Number (not float64).
func decodeWithNumbers(data []byte) (interface{}, error) {
	var v interface{}
	d := json.NewDecoder(strings.NewReader(string(data)))
	d.UseNumber()
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

// resolveVectorsDir finds the vectors/capsule/ directory.
// Prefers the flag value, then walks up from CWD looking for vectors/capsule/vectors.json.
func resolveVectorsDir(flagVal string) (string, error) {
	if flagVal != "" {
		return flagVal, nil
	}
	// Check env var.
	if env := os.Getenv("AAC_VECTORS_DIR"); env != "" {
		return env, nil
	}
	// Walk up from CWD.
	cwd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	dir := cwd
	for {
		candidate := filepath.Join(dir, "vectors/capsule", "vectors.json")
		if _, err := os.Stat(candidate); err == nil {
			return filepath.Join(dir, "vectors/capsule"), nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return "", fmt.Errorf("vectors/capsule/vectors.json not found walking up from %s; set AAC_VECTORS_DIR", cwd)
}
