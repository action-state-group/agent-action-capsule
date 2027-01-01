// SPDX-License-Identifier: BSD-3-Clause

package controllerbinding

import (
	"bytes"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
)

// MethodJWT is the method of a JWT binding (CB §3.4).
const MethodJWT = "jwt_es256_pop/0"

// JWTTypes are the typ values a JWT binding may carry (CB §3.4).
var JWTTypes = []string{"capsule-key-binding+jwt", "arbiter-key-binding+jwt"}

// maxNumericDate is the largest iat or exp of a JWT binding,
// 9999-12-31T23:59:59Z, so each is a time of IP §5.2 (CB §3.4).
const maxNumericDate = 253402300799

var (
	// jwtForm is a JWT binding: three base64url segments joined by "."
	// (CB §3.4). Octets that are not are read as a binding record.
	jwtForm = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
	b64Form = regexp.MustCompile(`^[A-Za-z0-9_-]*$`)
)

// jwtPopMembers are the payload members pop signs, and jwtDigestMembers
// those the binding digest covers: what pop signs, and pop (CB §3.4).
var (
	jwtPopMembers    = []string{"iss", "sub", "kid", "iat", "exp"}
	jwtDigestMembers = []string{"iss", "sub", "kid", "iat", "exp", "pop"}
)

// b64url decodes unpadded base64url that encodes back to itself (CB §3.4).
func b64url(segment string) ([]byte, bool) {
	if !b64Form.MatchString(segment) {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(segment)
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != segment {
		return nil, false
	}
	return raw, true
}

// numericDate reads an integer NumericDate from 0 to 9999-12-31T23:59:59Z;
// -0 is 0 (CB §3.4).
func numericDate(v any) (int64, bool) {
	number, ok := v.(evidencerequest.JSONNumber)
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseInt(string(number), 10, 64)
	if err != nil || n < 0 || n > maxNumericDate {
		return 0, false
	}
	return n, true
}

// jwt is a well-formed JWT binding (CB §3.4).
type jwt struct {
	kid, sub     string
	iat, exp     int64
	payload      map[string]any
	signingInput []byte
	signature    []byte
}

// parseJWT is the JWT binding in record, or ok false when it is malformed
// (CB §3.4).
func parseJWT(record []byte) (j jwt, ok bool) {
	segments := bytes.Split(record, []byte("."))
	raw := make([][]byte, 3)
	for i, segment := range segments {
		if raw[i], ok = b64url(string(segment)); !ok {
			return j, false
		}
	}
	headerValue, err := evidencerequest.DecodeJSON(raw[0])
	header, isObject := headerValue.(map[string]any)
	if err != nil || !isObject || !hasMembers(header, []string{"alg", "typ", "kid"}) || header["alg"] != "ES256" {
		return j, false
	}
	typ, _ := header["typ"].(string)
	kid, _ := header["kid"].(string)
	if !slices.Contains(JWTTypes, typ) || len(kid) != 43 { // a typ that is not text is ""
		return j, false
	}
	if _, ok := b64url(kid); !ok {
		return j, false
	}
	payloadValue, err := evidencerequest.DecodeJSON(raw[1])
	payload, isObject := payloadValue.(map[string]any)
	if err != nil || !isObject {
		return j, false
	}
	names := []string{"iss", "sub", "kid", "iat", "exp", "pop"}
	if _, present := payload["cnf"]; present {
		names = append(names, "cnf")
	}
	if !hasMembers(payload, names) || payload["kid"] != kid {
		return j, false
	}
	iss, _ := payload["iss"].(string)
	sub, _ := payload["sub"].(string)
	pop, _ := payload["pop"].(string)
	iat, ok1 := numericDate(payload["iat"])
	exp, ok2 := numericDate(payload["exp"])
	if iss == "" || !evidencerequest.IsDigest(sub) || !hex128.MatchString(pop) || !ok1 || !ok2 || iat >= exp {
		return j, false
	}
	if cnf, present := payload["cnf"]; present && !cnfIsSub(cnf, sub) {
		return j, false
	}
	return jwt{kid: kid, sub: sub, iat: iat, exp: exp, payload: payload,
		signingInput: record[:len(segments[0])+1+len(segments[1])], signature: raw[2]}, true
}

// cnfIsSub reports whether cnf is exactly {"jwk": {"kty": "OKP", "crv":
// "Ed25519", "x": <sub>}} (CB §3.4).
func cnfIsSub(cnf any, sub string) bool {
	c, ok := cnf.(map[string]any)
	if !ok || !hasMembers(c, []string{"jwk"}) {
		return false
	}
	k, ok := c["jwk"].(map[string]any)
	raw, _ := hex.DecodeString(sub)
	return ok && hasMembers(k, []string{"kty", "crv", "x"}) && k["kty"] == "OKP" && k["crv"] == "Ed25519" &&
		k["x"] == base64.RawURLEncoding.EncodeToString(raw)
}

// jwkFor finds the delivered JWK whose RFC 7638 thumbprint is kid (CB
// §3.4). found is false when none is; x is nil when that JWK is not a point
// on P-256.
func jwkFor(jwks [][]byte, kid string) (x, y *big.Int, found bool) {
	for _, octets := range jwks {
		value, err := evidencerequest.DecodeJSON(octets)
		k, ok := value.(map[string]any)
		if err != nil || !ok || k["kty"] != "EC" || k["crv"] != "P-256" {
			continue
		}
		xs, ok1 := k["x"].(string)
		ys, ok2 := k["y"].(string)
		if !ok1 || !ok2 {
			continue
		}
		// RFC 7638 §3.2: the required members in lexicographic order, no
		// whitespace: their JCS, which escapes x and y as JSON does.
		members, err := evidencerequest.EncodeJCS(map[string]any{"crv": "P-256", "kty": "EC", "x": xs, "y": ys})
		thumb := sha256.Sum256(members)
		if err != nil || base64.RawURLEncoding.EncodeToString(thumb[:]) != kid {
			continue
		}
		rx, okx := b64url(xs)
		ry, oky := b64url(ys)
		if !okx || !oky || len(rx) != 32 || len(ry) != 32 {
			return nil, nil, true
		}
		px, py := new(big.Int).SetBytes(rx), new(big.Int).SetBytes(ry)
		if !elliptic.P256().IsOnCurve(px, py) { // also refuses x or y >= p
			return nil, nil, true
		}
		return px, py, true
	}
	return nil, nil, false
}

// compressed is the p256 key identifier of a point (CB §3.3).
func compressed(x, y *big.Int) string {
	return hex.EncodeToString(elliptic.MarshalCompressed(elliptic.P256(), x, y))
}

// verifyJWT checks a JWT binding (CB §3.4) and reports it as a binding
// record is reported (§6, §7).
func verifyJWT(record []byte, ts []time.Time, opts Options) Report {
	report := Report{Properties: map[string]string{}, Proves: []string{}}
	j, ok := parseJWT(record)
	if !ok {
		report.Properties[PropertyForm] = evidencerequest.StatusFail
		return report
	}
	digestInput, err := evidencerequest.EncodeJCS(subset(j.payload, jwtDigestMembers))
	if err != nil { // every member was checked in parseJWT, so this does not happen
		report.Properties[PropertyForm] = evidencerequest.StatusFail
		return report
	}
	report.Properties[PropertyForm] = evidencerequest.StatusPass
	report.Claim = ClaimSameController
	report.BindingDigest = evidencerequest.Digest(digestInput)
	notBefore, notAfter := time.Unix(j.iat, 0).UTC(), time.Unix(j.exp, 0).UTC()
	report.NotBefore, report.NotAfter = notBefore.Format(time.RFC3339), notAfter.Format(time.RFC3339)

	keys, types := []string{j.sub}, []string{KeyEd25519}
	x, y, found := jwkFor(opts.JWKs, j.kid)
	switch {
	case !found:
		// No delivered key is the JWT's: which P-256 key it binds is unknown.
		report.Properties[PropertySignatures] = evidencerequest.StatusNotChecked
	case x == nil:
		report.Properties[PropertySignatures] = evidencerequest.StatusFail
	default:
		key := compressed(x, y)
		keys, types = []string{key, j.sub}, []string{KeyP256, KeyEd25519}
		if j.sub < key {
			keys, types = []string{j.sub, key}, []string{KeyEd25519, KeyP256}
		}
		popInput, err := evidencerequest.EncodeJCS(subset(j.payload, jwtPopMembers))
		good := err == nil && verifyECDSA(x, y, j.signingInput, j.signature, false) &&
			verifyHex(j.sub, j.payload["pop"], popInput)
		report.Properties[PropertySignatures] = evidencerequest.StatusFail
		if good {
			report.Properties[PropertySignatures] = evidencerequest.StatusPass
		}
	}
	// Until the P-256 key is known the binding names no pair (CB §3.4); a
	// revocation by sub is still read.
	if len(keys) == 2 {
		report.Keys = keys
	}
	windowAndRevocation(&report, keys, types, notBefore, notAfter, ts, opts)
	if report.Properties[PropertySignatures] == evidencerequest.StatusPass {
		report.Proves = append(report.Proves, provesControl, claims[ClaimSameController].states)
	}
	return report
}

// subset is m's members named in names.
func subset(m map[string]any, names []string) map[string]any {
	out := make(map[string]any, len(names))
	for _, n := range names {
		out[n] = m[n]
	}
	return out
}
