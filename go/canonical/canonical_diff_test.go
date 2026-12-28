// SPDX-License-Identifier: BSD-3-Clause
package canonical_test

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"unicode/utf16"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
)

const (
	releasedModulePath = "github.com/action-state-group/agent-action-capsule/go"
	releasedModuleVer  = "v0.38.0"
	releasedGoMod      = "module released_canonical_oracle\n\ngo 1.27.0\n\nrequire " + releasedModulePath + " " + releasedModuleVer + "\n"
	releasedGoSum      = "" +
		"github.com/action-state-group/agent-action-capsule/go v0.38.0 h1:FfxavLaYtphxfUeezMrxvQcgXqKdZ0aRgHyQ2yKoAl8=\n" +
		"github.com/action-state-group/agent-action-capsule/go v0.38.0/go.mod h1:58bLC1vwRTxsRWaRe2S7aBF4q3YEaTlvKiVR/Ybv0uE=\n"

	// Minimum JSON vector counts across vectors/ (898) and provenance-mode-vectors/ (55).
	// The test fails if the compared count is zero or drops below these floors.
	minVectorsJSONFiles        = 898
	minProvenanceModeJSONFiles = 55
	minTotalVectorJSONFiles    = minVectorsJSONFiles + minProvenanceModeJSONFiles
	minLedgerJSONLLines        = 1
)

var (
	oracleBuildOnce sync.Once
	oracleBinPath   string
	oracleBuildErr  error
	oracleOffline   bool
	oracleDirOwned  string
)

func TestMain(m *testing.M) {
	// Share one temporary directory across fuzz coordinator and child workers
	// so the released v0.38.0 oracle binary is compiled at most once.
	if os.Getenv("AAC_CANONICAL_ORACLE_DIR") == "" {
		if dir, err := os.MkdirTemp("", "aac-canonical-oracle-*"); err == nil {
			oracleDirOwned = dir
			_ = os.Setenv("AAC_CANONICAL_ORACLE_DIR", dir)
		}
	}
	code := m.Run()
	if oracleDirOwned != "" {
		_ = os.RemoveAll(oracleDirOwned)
	}
	os.Exit(code)
}

func buildReleasedOracle(tb testing.TB) string {
	tb.Helper()
	oracleBuildOnce.Do(func() {
		dir := os.Getenv("AAC_CANONICAL_ORACLE_DIR")
		if dir == "" {
			var err error
			dir, err = os.MkdirTemp("", "aac-canonical-oracle-worker-*")
			if err != nil {
				oracleBuildErr = err
				return
			}
		}
		binName := "oracle"
		if runtime.GOOS == "windows" {
			binName += ".exe"
		}
		binPath := filepath.Join(dir, binName)
		if info, err := os.Stat(binPath); err == nil && !info.IsDir() {
			oracleBinPath = binPath
			return
		}

		srcDir := filepath.Join(dir, fmt.Sprintf("src-%d", os.Getpid()))
		if err := os.MkdirAll(srcDir, 0o700); err != nil {
			oracleBuildErr = err
			return
		}
		defer os.RemoveAll(srcDir)

		if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte(releasedGoMod), 0o600); err != nil {
			oracleBuildErr = err
			return
		}
		if err := os.WriteFile(filepath.Join(srcDir, "go.sum"), []byte(releasedGoSum), 0o600); err != nil {
			oracleBuildErr = err
			return
		}
		if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(releasedOracleMainSrc), 0o600); err != nil {
			oracleBuildErr = err
			return
		}

		tmpBin := filepath.Join(dir, fmt.Sprintf("oracle-%d.tmp", os.Getpid()))
		cmd := exec.Command("go", "build", "-mod=readonly", "-o", tmpBin, ".")
		cmd.Dir = srcDir
		var env []string
		for _, kv := range os.Environ() {
			if strings.HasPrefix(kv, "GOFLAGS=") || strings.HasPrefix(kv, "GOWORK=") || strings.HasPrefix(kv, "GO111MODULE=") {
				continue
			}
			env = append(env, kv)
		}
		env = append(env, "GOFLAGS=", "GOWORK=off", "GO111MODULE=on")
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err != nil {
			if strings.EqualFold(os.Getenv("GOPROXY"), "off") && strings.Contains(string(out), "module lookup disabled by GOPROXY=off") {
				oracleOffline = true
				oracleBuildErr = fmt.Errorf("GOPROXY=off and released %s@%s is not in GOMODCACHE", releasedModulePath, releasedModuleVer)
				return
			}
			oracleBuildErr = fmt.Errorf("build released oracle %s@%s: %v\n%s", releasedModulePath, releasedModuleVer, err, string(out))
			return
		}
		if err := os.Rename(tmpBin, binPath); err != nil {
			if _, statErr := os.Stat(binPath); statErr == nil {
				_ = os.Remove(tmpBin)
				oracleBinPath = binPath
				return
			}
			_ = os.Remove(tmpBin)
			oracleBuildErr = err
			return
		}
		oracleBinPath = binPath
	})

	if oracleOffline {
		tb.Skip(oracleBuildErr.Error())
	}
	if oracleBuildErr != nil {
		tb.Fatal(oracleBuildErr)
	}
	return oracleBinPath
}

type errInfo struct {
	Text []byte `json:"text,omitempty"`
	Kind string `json:"kind,omitempty"`
	Path []byte `json:"path,omitempty"`
}

// errInfoEqual compares this package's error with the released module's. The
// one difference allowed: the released float refusal cites §5.1, where the rule
// is in §2 of the draft (#1193).
func errInfoEqual(got, released errInfo) bool {
	text := bytes.Replace(released.Text, []byte("§5.1 forbids floating-point"), []byte("§2 forbids floating-point"), 1)
	return got.Kind == released.Kind && bytes.Equal(got.Text, text) && bytes.Equal(got.Path, released.Path)
}

type canonResult struct {
	TooDeep  bool    `json:"too_deep"`
	JCS      []byte  `json:"jcs,omitempty"`
	JCSErr   errInfo `json:"jcs_err,omitempty"`
	D256     string  `json:"d256,omitempty"`
	D256Err  errInfo `json:"d256_err,omitempty"`
	D384     string  `json:"d384,omitempty"`
	D384Err  errInfo `json:"d384_err,omitempty"`
	BadAlg   string  `json:"bad_alg,omitempty"`
	BadErr   errInfo `json:"bad_err,omitempty"`
	IsObject bool    `json:"is_obj,omitempty"`
	CapID    string  `json:"cap_id,omitempty"`
	CapErr   errInfo `json:"cap_err,omitempty"`
}

type oracleRequest struct {
	Mode string `json:"mode"`
	Raw  string `json:"raw,omitempty"`
	Path string `json:"path,omitempty"`
	Name string `json:"name,omitempty"`
}

type walkNodeResult struct {
	Label string      `json:"label,omitempty"`
	Res   canonResult `json:"res,omitempty"`
	Done  bool        `json:"done,omitempty"`
	Err   string      `json:"err,omitempty"`
}

type oracleResponse struct {
	Err   string      `json:"err,omitempty"`
	Res   canonResult `json:"res,omitempty"`
	Names []string    `json:"names,omitempty"`
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type oracleClient struct {
	mu     sync.Mutex
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.ReadCloser
	w      *bufio.Writer
	dec    *json.Decoder
	stderr lockedBuffer
}

func startOracleClient(tb testing.TB) *oracleClient {
	tb.Helper()
	bin := buildReleasedOracle(tb)
	cmd := exec.Command(bin)
	c := &oracleClient{cmd: cmd}
	cmd.Stderr = &c.stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		tb.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		tb.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		tb.Fatal(err)
	}
	c.stdin = stdin
	c.stdout = stdout
	c.w = bufio.NewWriterSize(stdin, 64*1024)
	c.dec = json.NewDecoder(bufio.NewReaderSize(stdout, 64*1024))
	return c
}

func (c *oracleClient) close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stdin != nil {
		_ = c.w.Flush()
		_ = c.stdin.Close()
		c.stdin = nil
	}
	if c.stdout != nil {
		_ = c.stdout.Close()
		c.stdout = nil
	}
	if c.cmd != nil {
		_ = c.cmd.Wait()
		c.cmd = nil
	}
}

func (c *oracleClient) sendRequestLocked(tb testing.TB, req oracleRequest) {
	tb.Helper()
	b, err := json.Marshal(req)
	if err != nil {
		tb.Fatal(err)
	}
	if _, err := c.w.Write(b); err != nil {
		tb.Fatalf("oracle write: %v (stderr: %s)", err, c.stderr.String())
	}
	if err := c.w.WriteByte('\n'); err != nil {
		tb.Fatalf("oracle write newline: %v", err)
	}
	if err := c.w.Flush(); err != nil {
		tb.Fatalf("oracle flush: %v (stderr: %s)", err, c.stderr.String())
	}
}

func (c *oracleClient) call(tb testing.TB, req oracleRequest) oracleResponse {
	tb.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sendRequestLocked(tb, req)
	var resp oracleResponse
	if err := c.dec.Decode(&resp); err != nil {
		tb.Fatalf("oracle decode response: %v (stderr: %s)", err, c.stderr.String())
	}
	if resp.Err != "" {
		tb.Fatalf("oracle error for %+v: %s", req, resp.Err)
	}
	return resp
}

func (c *oracleClient) compareFileWalk(tb testing.TB, path, rel string, root interface{}) int {
	tb.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sendRequestLocked(tb, oracleRequest{Mode: "file_walk", Path: path})
	nodes := 0
	walkSubNodes(root, rel, func(label string, node interface{}) {
		var want walkNodeResult
		if err := c.dec.Decode(&want); err != nil {
			tb.Fatalf("%s: oracle stream decode at node %d (%s): %v (stderr: %s)", rel, nodes, label, err, c.stderr.String())
		}
		if want.Err != "" {
			tb.Fatalf("%s: oracle error: %s", rel, want.Err)
		}
		if want.Done {
			tb.Fatalf("%s: oracle ended early at node %d (%s)", rel, nodes, label)
		}
		assertCanonResultEqual(tb, label, want.Res, evalCurrent(node))
		nodes++
	})
	var tail walkNodeResult
	if err := c.dec.Decode(&tail); err != nil {
		tb.Fatalf("%s: oracle stream sentinel decode after %d nodes: %v (stderr: %s)", rel, nodes, err, c.stderr.String())
	}
	if tail.Err != "" {
		tb.Fatalf("%s: oracle error: %s", rel, tail.Err)
	}
	if !tail.Done {
		tb.Fatalf("%s: oracle emitted extra node %q after local walk finished at %d nodes", rel, tail.Label, nodes)
	}
	return nodes
}

func classifyErr(err error) errInfo {
	if err == nil {
		return errInfo{}
	}
	info := errInfo{Text: []byte(err.Error()), Kind: "other"}
	var fe *canonical.FloatError
	if errors.As(err, &fe) {
		info.Kind = "float"
		info.Path = []byte(fe.Path)
		return info
	}
	var ue *canonical.UnsafeIntError
	if errors.As(err, &ue) {
		info.Kind = "unsafe_int"
		info.Path = []byte(ue.Path)
		return info
	}
	var de *canonical.DigestAlgError
	if errors.As(err, &de) {
		info.Kind = "digest_alg"
		return info
	}
	return info
}

func evalCurrent(v interface{}) canonResult {
	var res canonResult
	res.TooDeep = canonical.TooDeep(v)
	jcsBytes, err := canonical.JCS(v)
	res.JCS = jcsBytes
	res.JCSErr = classifyErr(err)

	res.D256, err = canonical.JSONDigest(v)
	res.D256Err = classifyErr(err)

	res.D384, err = canonical.JSONDigestUnder(v, canonical.DigestAlgSHA384)
	res.D384Err = classifyErr(err)

	res.BadAlg, err = canonical.JSONDigestUnder(v, "SHA-512")
	res.BadErr = classifyErr(err)

	if m, ok := v.(map[string]interface{}); ok {
		res.IsObject = true
		res.CapID, err = canonical.ComputeCapsuleID(m)
		res.CapErr = classifyErr(err)
	}
	return res
}

func assertCanonResultEqual(tb testing.TB, label string, want, got canonResult) {
	tb.Helper()
	if got.TooDeep != want.TooDeep {
		tb.Fatalf("%s: TooDeep mismatch: got %v, want %v", label, got.TooDeep, want.TooDeep)
	}
	if !errInfoEqual(got.JCSErr, want.JCSErr) {
		tb.Fatalf("%s: JCS err mismatch:\ngot:  kind=%q text=%q path=%q\nwant: kind=%q text=%q path=%q",
			label, got.JCSErr.Kind, got.JCSErr.Text, got.JCSErr.Path, want.JCSErr.Kind, want.JCSErr.Text, want.JCSErr.Path)
	}
	if len(want.JCSErr.Text) == 0 && !bytes.Equal(got.JCS, want.JCS) {
		tb.Fatalf("%s: JCS bytes mismatch:\ngot:  %q\nwant: %q", label, got.JCS, want.JCS)
	}
	if !errInfoEqual(got.D256Err, want.D256Err) || got.D256 != want.D256 {
		tb.Fatalf("%s: JSONDigest mismatch: got (%q, kind=%q text=%q path=%q), want (%q, kind=%q text=%q path=%q)",
			label, got.D256, got.D256Err.Kind, got.D256Err.Text, got.D256Err.Path, want.D256, want.D256Err.Kind, want.D256Err.Text, want.D256Err.Path)
	}
	if !errInfoEqual(got.D384Err, want.D384Err) || got.D384 != want.D384 {
		tb.Fatalf("%s: JSONDigestUnder(SHA-384) mismatch: got (%q, kind=%q text=%q path=%q), want (%q, kind=%q text=%q path=%q)",
			label, got.D384, got.D384Err.Kind, got.D384Err.Text, got.D384Err.Path, want.D384, want.D384Err.Kind, want.D384Err.Text, want.D384Err.Path)
	}
	if !errInfoEqual(got.BadErr, want.BadErr) || got.BadAlg != want.BadAlg {
		tb.Fatalf("%s: JSONDigestUnder(SHA-512) mismatch: got (%q, kind=%q text=%q path=%q), want (%q, kind=%q text=%q path=%q)",
			label, got.BadAlg, got.BadErr.Kind, got.BadErr.Text, got.BadErr.Path, want.BadAlg, want.BadErr.Kind, want.BadErr.Text, want.BadErr.Path)
	}
	if got.IsObject != want.IsObject {
		tb.Fatalf("%s: IsObject mismatch: got %v, want %v", label, got.IsObject, want.IsObject)
	}
	if want.IsObject && (!errInfoEqual(got.CapErr, want.CapErr) || got.CapID != want.CapID) {
		tb.Fatalf("%s: ComputeCapsuleID mismatch: got (%q, kind=%q text=%q path=%q), want (%q, kind=%q text=%q path=%q)",
			label, got.CapID, got.CapErr.Kind, got.CapErr.Text, got.CapErr.Path, want.CapID, want.CapErr.Kind, want.CapErr.Text, want.CapErr.Path)
	}
}

func decodeSingleJSON(data []byte) (interface{}, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v interface{}
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	var extra interface{}
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("unexpected trailing JSON token: %v", err)
	}
	return v, nil
}

func walkSubNodes(root interface{}, rootLabel string, fn func(label string, v interface{})) {
	var walk func(cur interface{}, label string)
	walk = func(cur interface{}, label string) {
		fn(label, cur)
		switch x := cur.(type) {
		case map[string]interface{}:
			ks := make([]string, 0, len(x))
			for k := range x {
				ks = append(ks, k)
			}
			slices.SortFunc(ks, cmp.Compare)
			for _, k := range ks {
				walk(x[k], label+"."+k)
			}
		case []interface{}:
			for i, elem := range x {
				walk(elem, fmt.Sprintf("%s[%d]", label, i))
			}
		}
	}
	walk(root, rootLabel)
}

func classifySkippedNonJSON(rel string) (string, bool) {
	base := filepath.Base(rel)
	if base == "SHA256SUMS" {
		return "checksum manifest", true
	}
	switch filepath.Ext(rel) {
	case ".md":
		return "documentation", true
	case ".cose":
		return "binary COSE_Sign1 bytes", true
	case ".header":
		return "raw HTTP header bytes", true
	case ".octets":
		return "raw octet payload", true
	case ".py":
		return "vector generator script", true
	case ".txt":
		return "plain text digest fixture", true
	default:
		return "", false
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

func buildEdgeCases() map[string]interface{} {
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

	return map[string]interface{}{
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
}

// TestDifferentialAgainstReleasedModule compares the current go/canonical
// implementation against the compiled released Go module (v0.38.0) across every
// vector under vectors/ and provenance-mode-vectors/, the capsule-emit JSONL
// fixture, and hand-crafted edge/cycle/error-precedence inputs.
func TestDifferentialAgainstReleasedModule(t *testing.T) {
	oracle := startOracleClient(t)
	defer oracle.close()

	t.Run("all repository vectors", func(t *testing.T) {
		type skippedFile struct {
			path   string
			reason string
		}
		repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
		if err != nil {
			t.Fatal(err)
		}
		vectorRoots := []struct {
			name     string
			minFiles int
		}{
			{name: "vectors", minFiles: minVectorsJSONFiles},
			{name: "provenance-mode-vectors", minFiles: minProvenanceModeJSONFiles},
		}

		totalCompared := 0
		totalNodes := 0
		var skipped []skippedFile
		skippedByReason := map[string]int{}

		for _, vr := range vectorRoots {
			rootDir := filepath.Join(repoRoot, vr.name)
			compared := 0
			err := filepath.WalkDir(rootDir, func(path string, d fs.DirEntry, walkErr error) error {
				if walkErr != nil {
					return walkErr
				}
				if d.IsDir() {
					if d.Name() == "__pycache__" {
						rel, err := filepath.Rel(repoRoot, path)
						if err != nil {
							return err
						}
						rel = filepath.ToSlash(rel)
						skipped = append(skipped, skippedFile{path: rel + "/", reason: "python bytecode cache"})
						skippedByReason["python bytecode cache"]++
						return fs.SkipDir
					}
					return nil
				}
				rel, err := filepath.Rel(repoRoot, path)
				if err != nil {
					return err
				}
				rel = filepath.ToSlash(rel)

				if filepath.Ext(path) != ".json" {
					reason, ok := classifySkippedNonJSON(rel)
					if !ok {
						return fmt.Errorf("unexpected non-JSON file %s (not classified in skip allowlist)", rel)
					}
					skipped = append(skipped, skippedFile{path: rel, reason: reason})
					skippedByReason[reason]++
					return nil
				}

				data, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				v, err := decodeSingleJSON(data)
				if err != nil {
					return fmt.Errorf("failed to decode JSON vector %s: %w", rel, err)
				}

				fileNodes := oracle.compareFileWalk(t, path, rel, v)

				compared++
				totalCompared++
				totalNodes += fileNodes
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if compared == 0 || compared < vr.minFiles {
				t.Fatalf("%s: compared %d JSON vector files, want at least %d", vr.name, compared, vr.minFiles)
			}
			t.Logf("%s: compared %d JSON vector files against released %s", vr.name, compared, releasedModuleVer)
		}

		if totalCompared == 0 || totalCompared < minTotalVectorJSONFiles {
			t.Fatalf("compared %d total JSON vector files, want at least %d", totalCompared, minTotalVectorJSONFiles)
		}

		// List every skipped non-JSON file explicitly so nothing is silently omitted.
		slices.SortFunc(skipped, func(a, b skippedFile) int { return cmp.Compare(a.path, b.path) })
		var reasonSummary []string
		for r, n := range skippedByReason {
			reasonSummary = append(reasonSummary, fmt.Sprintf("%s=%d", r, n))
		}
		slices.Sort(reasonSummary)
		t.Logf("compared %d JSON vector files (%d nodes) against %s@%s; skipped %d non-JSON files (%s)",
			totalCompared, totalNodes, releasedModulePath, releasedModuleVer, len(skipped), strings.Join(reasonSummary, ", "))
		for _, sf := range skipped {
			t.Logf("  skipped [%s]: %s", sf.reason, sf.path)
		}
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
		compared := 0
		for s.Scan() {
			line := strings.TrimSpace(s.Text())
			if line == "" {
				continue
			}
			v, err := decodeSingleJSON([]byte(line))
			if err != nil {
				t.Fatal(err)
			}
			want := oracle.call(t, oracleRequest{
				Mode: "json",
				Raw:  base64.StdEncoding.EncodeToString([]byte(line)),
			}).Res
			assertCanonResultEqual(t, fmt.Sprintf("ledger[%d]", compared), want, evalCurrent(v))
			compared++
		}
		if err := s.Err(); err != nil {
			t.Fatal(err)
		}
		if compared < minLedgerJSONLLines {
			t.Fatalf("compared %d JSONL ledger lines, want at least %d", compared, minLedgerJSONLLines)
		}
		t.Logf("compared %d JSONL lines from capsule_emit_ledger.jsonl against released %s", compared, releasedModuleVer)
	})

	t.Run("hand-crafted edge cases and error precedence", func(t *testing.T) {
		cases := buildEdgeCases()
		localNames := make([]string, 0, len(cases))
		for name := range cases {
			localNames = append(localNames, name)
		}
		slices.Sort(localNames)

		oracleNames := oracle.call(t, oracleRequest{Mode: "edge_names"}).Names
		slices.Sort(oracleNames)
		if !slices.Equal(localNames, oracleNames) {
			t.Fatalf("edge case list diverged between test and oracle:\nlocal:  %v\noracle: %v", localNames, oracleNames)
		}
		if len(localNames) == 0 {
			t.Fatal("edge case list is empty")
		}

		for _, name := range localNames {
			name := name
			t.Run(name, func(t *testing.T) {
				want := oracle.call(t, oracleRequest{Mode: "edge", Name: name}).Res
				assertCanonResultEqual(t, name, want, evalCurrent(cases[name]))
			})
		}
	})
}

// TestCyclicLargeStringRefusedBeforeWriting checks that a self-referential Go
// value carrying a large string sibling is refused before writing any output,
// rather than copying the string up to MaxNestingDepth times (~2 GiB for 16 MiB).
func TestCyclicLargeStringRefusedBeforeWriting(t *testing.T) {
	big := strings.Repeat("x", 16<<20)

	mapCycle := map[string]interface{}{"a": big}
	mapCycle["b"] = mapCycle

	sliceCycle := []interface{}{big, nil}
	sliceCycle[1] = sliceCycle

	capsuleCycle := map[string]interface{}{
		"format_version":      "4",
		"canonicalization_id": "jcs",
		"a":                   big,
	}
	capsuleCycle["b"] = capsuleCycle

	const maxAllowedAlloc = 64 << 10 // 64 KiB; writing the 16 MiB string once would exceed 16 MiB (~2 GiB for 128 levels)

	check := func(name string, fn func() error) {
		t.Helper()
		// Warm once to verify exact error text, then measure allocation delta.
		if err := fn(); err == nil || err.Error() != "value is nested too deeply or contains itself" {
			t.Fatalf("%s: got err=%v, want depth error", name, err)
		}
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		err := fn()
		runtime.ReadMemStats(&after)
		if err == nil || err.Error() != "value is nested too deeply or contains itself" {
			t.Fatalf("%s: got err=%v, want depth error", name, err)
		}
		delta := after.TotalAlloc - before.TotalAlloc
		if delta > maxAllowedAlloc {
			t.Fatalf("%s: allocated %d bytes before refusing cyclic value (limit %d)", name, delta, maxAllowedAlloc)
		}
	}

	check("JCS(mapCycle)", func() error { _, err := canonical.JCS(mapCycle); return err })
	check("JSONDigest(mapCycle)", func() error { _, err := canonical.JSONDigest(mapCycle); return err })
	check("JCS(sliceCycle)", func() error { _, err := canonical.JCS(sliceCycle); return err })
	check("JSONDigest(sliceCycle)", func() error { _, err := canonical.JSONDigest(sliceCycle); return err })
	check("ComputeCapsuleID(capsuleCycle)", func() error { _, err := canonical.ComputeCapsuleID(capsuleCycle); return err })
}

// TestDepthErrorDistinctValues checks that repeated depth errors return a new
// error value each time, matching the released v0.38.0 implementation.
func TestDepthErrorDistinctValues(t *testing.T) {
	deep129 := buildNested(canonical.MaxNestingDepth+1, true, json.Number("1"))
	capsuleDeep := map[string]interface{}{
		"format_version":      "4",
		"canonicalization_id": "jcs",
		"payload":             deep129,
	}

	check := func(name string, fn func() error) {
		t.Helper()
		err1 := fn()
		err2 := fn()
		if err1 == nil || err2 == nil {
			t.Fatalf("%s: expected non-nil errors, got (%v, %v)", name, err1, err2)
		}
		if err1.Error() != "value is nested too deeply or contains itself" || err2.Error() != err1.Error() {
			t.Fatalf("%s: unexpected error texts: %q, %q", name, err1.Error(), err2.Error())
		}
		if err1 == err2 {
			t.Fatalf("%s: two depth errors compared equal (%p == %p); want a new error value each time", name, err1, err2)
		}
	}

	check("JCS", func() error { _, err := canonical.JCS(deep129); return err })
	check("JSONDigest", func() error { _, err := canonical.JSONDigest(deep129); return err })
	check("JSONDigestUnder(SHA-384)", func() error { _, err := canonical.JSONDigestUnder(deep129, canonical.DigestAlgSHA384); return err })
	check("ComputeCapsuleID", func() error { _, err := canonical.ComputeCapsuleID(capsuleDeep); return err })
}

// TestConcurrentJCSAndDigest checks pool safety and zero slice aliasing under -race.
func TestConcurrentJCSAndDigest(t *testing.T) {
	oracle := startOracleClient(t)
	defer oracle.close()

	base, err := decodeSingleJSON([]byte(smallNestedBenchJSON))
	if err != nil {
		t.Fatal(err)
	}
	want := oracle.call(t, oracleRequest{
		Mode: "json",
		Raw:  base64.StdEncoding.EncodeToString([]byte(smallNestedBenchJSON)),
	}).Res
	if len(want.JCSErr.Text) != 0 || len(want.D256Err.Text) != 0 {
		t.Fatalf("unexpected oracle error: %+v", want)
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
				if !bytes.Equal(b, want.JCS) {
					t.Errorf("JCS mismatch: %q vs %q", b, want.JCS)
					return
				}
				// Mutate returned slice to prove it is not aliased to a pooled buffer.
				if len(b) > 0 {
					b[0] = 'X'
				}
				kept = append(kept, b)

				d, err := canonical.JSONDigest(base)
				if err != nil || d != want.D256 {
					t.Errorf("JSONDigest = (%q, %v), want %q", d, err, want.D256)
					return
				}
			}
			_ = kept
		}()
	}
	wg.Wait()
}

func sameUTF16(a, b string) bool {
	return slices.Equal(utf16.Encode([]rune(a)), utf16.Encode([]rune(b)))
}

// buildFuzzTree deterministically constructs arbitrary Go value trees from
// fuzz bytes, including invalid UTF-8 strings/keys, floats, unsafe ints, -0,
// unsupported Go types, capsule-shaped maps, and deep nesting up to 132.
// Kept identical in releasedOracleMainSrc so both implementations evaluate the
// exact same Go tree.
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
				// decoding: Go map iteration is randomized and both released
				// and optimized code sort by UTF-16 code units, so two distinct
				// keys with equal UTF-16 sequences are nondeterministic even in
				// the released module.
				collides := false
				for existing := range m {
					if existing != k && sameUTF16(k, existing) {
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
			d := 126 + int(next()%5) // 126..130
			return buildNested(d, next()%2 == 0, build(depth+1))
		case 8:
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
// capsule maps), failing on the first difference from the released v0.38.0
// Go module.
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

	oracle := startOracleClient(f)
	f.Cleanup(oracle.close)

	f.Fuzz(func(t *testing.T, raw []byte) {
		rawB64 := base64.StdEncoding.EncodeToString(raw)

		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var decoded interface{}
		if err := dec.Decode(&decoded); err == nil {
			want := oracle.call(t, oracleRequest{Mode: "json", Raw: rawB64}).Res
			assertCanonResultEqual(t, "json", want, evalCurrent(decoded))
		}

		tree := buildFuzzTree(raw)
		wantTree := oracle.call(t, oracleRequest{Mode: "tree", Raw: rawB64}).Res
		assertCanonResultEqual(t, "tree", wantTree, evalCurrent(tree))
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

// releasedOracleMainSrc is compiled into a standalone helper binary importing
// the released github.com/action-state-group/agent-action-capsule/go v0.38.0
// module so differential tests and fuzzing compare directly against the
// released package rather than an in-file copy.
const releasedOracleMainSrc = `package main

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"

	released "github.com/action-state-group/agent-action-capsule/go/canonical"
)

type errInfo struct {
	Text []byte ` + "`json:\"text,omitempty\"`" + `
	Kind string ` + "`json:\"kind,omitempty\"`" + `
	Path []byte ` + "`json:\"path,omitempty\"`" + `
}

type canonResult struct {
	TooDeep  bool    ` + "`json:\"too_deep\"`" + `
	JCS      []byte  ` + "`json:\"jcs,omitempty\"`" + `
	JCSErr   errInfo ` + "`json:\"jcs_err,omitempty\"`" + `
	D256     string  ` + "`json:\"d256,omitempty\"`" + `
	D256Err  errInfo ` + "`json:\"d256_err,omitempty\"`" + `
	D384     string  ` + "`json:\"d384,omitempty\"`" + `
	D384Err  errInfo ` + "`json:\"d384_err,omitempty\"`" + `
	BadAlg   string  ` + "`json:\"bad_alg,omitempty\"`" + `
	BadErr   errInfo ` + "`json:\"bad_err,omitempty\"`" + `
	IsObject bool    ` + "`json:\"is_obj,omitempty\"`" + `
	CapID    string  ` + "`json:\"cap_id,omitempty\"`" + `
	CapErr   errInfo ` + "`json:\"cap_err,omitempty\"`" + `
}

type request struct {
	Mode string ` + "`json:\"mode\"`" + `
	Raw  string ` + "`json:\"raw,omitempty\"`" + `
	Path string ` + "`json:\"path,omitempty\"`" + `
	Name string ` + "`json:\"name,omitempty\"`" + `
}

type walkNodeResult struct {
	Label string      ` + "`json:\"label,omitempty\"`" + `
	Res   canonResult ` + "`json:\"res,omitempty\"`" + `
	Done  bool        ` + "`json:\"done,omitempty\"`" + `
	Err   string      ` + "`json:\"err,omitempty\"`" + `
}

type response struct {
	Err   string      ` + "`json:\"err,omitempty\"`" + `
	Res   canonResult ` + "`json:\"res,omitempty\"`" + `
	Names []string    ` + "`json:\"names,omitempty\"`" + `
}

func classifyErr(err error) errInfo {
	if err == nil {
		return errInfo{}
	}
	info := errInfo{Text: []byte(err.Error()), Kind: "other"}
	var fe *released.FloatError
	if errors.As(err, &fe) {
		info.Kind = "float"
		info.Path = []byte(fe.Path)
		return info
	}
	var ue *released.UnsafeIntError
	if errors.As(err, &ue) {
		info.Kind = "unsafe_int"
		info.Path = []byte(ue.Path)
		return info
	}
	var de *released.DigestAlgError
	if errors.As(err, &de) {
		info.Kind = "digest_alg"
		return info
	}
	return info
}

func evalReleased(v interface{}) canonResult {
	var res canonResult
	res.TooDeep = released.TooDeep(v)
	jcsBytes, err := released.JCS(v)
	res.JCS = jcsBytes
	res.JCSErr = classifyErr(err)

	res.D256, err = released.JSONDigest(v)
	res.D256Err = classifyErr(err)

	res.D384, err = released.JSONDigestUnder(v, released.DigestAlgSHA384)
	res.D384Err = classifyErr(err)

	res.BadAlg, err = released.JSONDigestUnder(v, "SHA-512")
	res.BadErr = classifyErr(err)

	if m, ok := v.(map[string]interface{}); ok {
		res.IsObject = true
		res.CapID, err = released.ComputeCapsuleID(m)
		res.CapErr = classifyErr(err)
	}
	return res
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

func buildEdgeCases() map[string]interface{} {
	var allCtrl strings.Builder
	for r := rune(0); r < 0x20; r++ {
		allCtrl.WriteRune(r)
	}
	allCtrl.WriteString("\x22\\</>&" + "\x7f\u0080\u009b\u2028\u2029\uD7FF\U00010000\U0001F600\U00010FFFF\uE000\uFFFD\uFFFF")

	mapCycle := map[string]interface{}{}
	mapCycle["self"] = mapCycle
	sliceCycle := []interface{}{nil}
	sliceCycle[0] = sliceCycle
	deep128 := buildNested(released.MaxNestingDepth, true, json.Number("1"))
	deep129 := buildNested(released.MaxNestingDepth+1, true, json.Number("1"))

	return map[string]interface{}{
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
}

func sameUTF16(a, b string) bool {
	return slices.Equal(utf16.Encode([]rune(a)), utf16.Encode([]rune(b)))
}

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
				collides := false
				for existing := range m {
					if existing != k && sameUTF16(k, existing) {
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
			d := 126 + int(next()%5)
			return buildNested(d, next()%2 == 0, build(depth+1))
		case 8:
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
			keys := []string{"", "a.b", "a[0]", "a\nb\x1b", "a\u2028", "\uD7FF", "\U0001F600", "\uE000", "\uFFFF", "x\xffy"}
			k := keys[int(next())%len(keys)]
			return map[string]interface{}{k: build(depth + 1)}
		default:
			return int(next())
		}
	}
	return build(0)
}

func main() {
	edges := buildEdgeCases()
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 0, 1024*1024), 64*1024*1024)
	w := bufio.NewWriterSize(os.Stdout, 64*1024)

	writeObj := func(v any, flush bool) {
		b, err := json.Marshal(v)
		if err != nil {
			fmt.Fprintf(os.Stderr, "marshal response: %v\n", err)
			os.Exit(1)
		}
		_, _ = w.Write(b)
		_ = w.WriteByte('\n')
		if flush {
			_ = w.Flush()
		}
	}
	writeResp := func(resp response) {
		writeObj(resp, true)
	}

	for scanner.Scan() {
		var req request
		if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
			writeResp(response{Err: err.Error()})
			continue
		}
		switch req.Mode {
		case "json":
			raw, err := base64.StdEncoding.DecodeString(req.Raw)
			if err != nil {
				writeResp(response{Err: err.Error()})
				continue
			}
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.UseNumber()
			var v interface{}
			if err := dec.Decode(&v); err != nil {
				writeResp(response{Err: err.Error()})
				continue
			}
			writeResp(response{Res: evalReleased(v)})
		case "tree":
			raw, err := base64.StdEncoding.DecodeString(req.Raw)
			if err != nil {
				writeResp(response{Err: err.Error()})
				continue
			}
			writeResp(response{Res: evalReleased(buildFuzzTree(raw))})
		case "edge_names":
			names := make([]string, 0, len(edges))
			for k := range edges {
				names = append(names, k)
			}
			writeResp(response{Names: names})
		case "edge":
			v, ok := edges[req.Name]
			if !ok {
				writeResp(response{Err: "unknown edge case: " + req.Name})
				continue
			}
			writeResp(response{Res: evalReleased(v)})
		case "file_walk":
			data, err := os.ReadFile(req.Path)
			if err != nil {
				writeObj(walkNodeResult{Err: err.Error()}, true)
				continue
			}
			dec := json.NewDecoder(bytes.NewReader(data))
			dec.UseNumber()
			var v interface{}
			if err := dec.Decode(&v); err != nil {
				writeObj(walkNodeResult{Err: err.Error()}, true)
				continue
			}
			var extra interface{}
			if err := dec.Decode(&extra); err != io.EOF {
				writeObj(walkNodeResult{Err: fmt.Sprintf("trailing token: %v", err)}, true)
				continue
			}
			var walk func(cur interface{}, label string)
			walk = func(cur interface{}, label string) {
				writeObj(walkNodeResult{Label: label, Res: evalReleased(cur)}, false)
				switch x := cur.(type) {
				case map[string]interface{}:
					ks := make([]string, 0, len(x))
					for k := range x {
						ks = append(ks, k)
					}
					slices.SortFunc(ks, cmp.Compare)
					for _, k := range ks {
						walk(x[k], label+"."+k)
					}
				case []interface{}:
					for i, elem := range x {
						walk(elem, fmt.Sprintf("%s[%d]", label, i))
					}
				}
			}
			walk(v, req.Path)
			writeObj(walkNodeResult{Done: true}, true)
		default:
			writeResp(response{Err: "unknown mode: " + req.Mode})
		}
	}
	if err := scanner.Err(); err != nil {
		fmt.Fprintf(os.Stderr, "scan: %v\n", err)
		os.Exit(1)
	}
}
`
