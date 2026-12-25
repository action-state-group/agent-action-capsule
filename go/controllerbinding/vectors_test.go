// SPDX-License-Identifier: BSD-3-Clause

package controllerbinding_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	cb "github.com/action-state-group/agent-action-capsule/go/controllerbinding"
	er "github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every case of vectors/controller-binding-v0 is run from its inputs alone,
// and the result is compared with the case's whole expected binding block and
// its issuer_independence status, shown_as and reason, as
// python/tests/test_controller_binding_v0_vectors.py compares its evaluator's.
// The halves' own signatures and satisfied_becomes belong to the interop
// profile verifier, not to this package.

type octets struct {
	OctetsText string `json:"octets_text"`
}

type vectorCase struct {
	ID   string `json:"id"`
	Pins struct {
		EvaluationTime string `json:"evaluation_time"`
		TrustPolicy    struct {
			CredentialIssuers []string `json:"credential_issuers"`
		} `json:"trust_policy"`
		VerificationPolicy struct {
			CredentialMethods []string `json:"credential_methods_implemented"`
		} `json:"verification_policy"`
	} `json:"pins"`
	Inputs struct {
		Halves      []octets `json:"halves"`
		Binding     octets   `json:"binding"`
		Revocations []octets `json:"revocations"`
		Credential  *octets  `json:"credential"`
		// JWKs are delivered beside a JWT binding (CB §3.4).
		JWKs []octets `json:"jwks"`
		// RevocationList is a declared revocation list (CB §5.1).
		RevocationList *struct {
			Declaration json.RawMessage `json:"declaration"`
			OctetsText  string          `json:"octets_text"`
		} `json:"revocation_list"`
	} `json:"inputs"`
	Expected struct {
		Binding struct {
			Claim          *string           `json:"claim"`
			BindingDigest  *string           `json:"binding_digest"`
			Keys           []string          `json:"keys"`
			Properties     map[string]string `json:"properties"`
			BindsPair      bool              `json:"binds_pair"`
			Applies        bool              `json:"applies"`
			Proves         []string          `json:"proves"`
			RevocationList *cb.ListReport    `json:"revocation_list"`
		} `json:"binding"`
		IssuerIndependence cb.IssuerIndependence `json:"issuer_independence"`
		Fails              []string              `json:"fails"`
	} `json:"expected"`
}

type corpus struct {
	CredentialMethod string       `json:"credential_method"`
	Cases            []vectorCase `json:"cases"`
}

func readCorpus(t *testing.T) corpus {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "vectors", "controller-binding-v0", "vectors.json"))
	require.NoError(t, err)
	var c corpus
	require.NoError(t, json.Unmarshal(data, &c))
	require.Len(t, c.Cases, 105)
	return c
}

// vectorCredential is the credential format the vectors fix for themselves
// (CB §10), checked under the case's pinned credential issuers. It is test
// code: the package ships no credential verifier.
func vectorCredential(issuers []string) cb.CredentialVerifier {
	return func(octets []byte, c cb.Credential, keys [2]string) string {
		value, err := er.DecodeJSON(octets)
		o, ok := value.(map[string]any)
		if err != nil || !ok || len(o) != 5 || o["issuer"] != c.Issuer || !slices.Contains(issuers, c.Issuer) {
			return er.StatusFail
		}
		for _, name := range []string{"issued_at", "organization", "sig"} {
			if _, ok := o[name].(string); !ok {
				return er.StatusFail
			}
		}
		named, ok := o["keys"].([]any)
		if !ok || len(named) != 2 || named[0] != keys[0] || named[1] != keys[1] {
			return er.StatusFail
		}
		sig, _ := o["sig"].(string)
		delete(o, "sig")
		signed, err := er.EncodeJCS(o)
		if err != nil || !verifyHex(c.Issuer, sig, signed) {
			return er.StatusFail
		}
		return er.StatusPass
	}
}

type half struct {
	IssuedAt string `json:"issued_at"`
	Producer string `json:"producer"`
}

func runCase(t *testing.T, c vectorCase, credentialMethod string) (cb.Report, [2]string, []time.Time) {
	t.Helper()
	var keys [2]string
	var times []time.Time
	for i, h := range c.Inputs.Halves {
		var parsed half
		require.NoError(t, json.Unmarshal([]byte(h.OctetsText), &parsed))
		at, err := time.Parse(time.RFC3339, parsed.IssuedAt)
		require.NoError(t, err)
		keys[i] = parsed.Producer
		times = append(times, at)
	}
	opts := cb.Options{CredentialVerifiers: map[string]cb.CredentialVerifier{}}
	for _, r := range c.Inputs.Revocations {
		opts.Revocations = append(opts.Revocations, []byte(r.OctetsText))
	}
	for _, k := range c.Inputs.JWKs {
		opts.JWKs = append(opts.JWKs, []byte(k.OctetsText))
	}
	if c.Inputs.Credential != nil {
		opts.Credential = []byte(c.Inputs.Credential.OctetsText)
	}
	if l := c.Inputs.RevocationList; l != nil {
		// The declaration goes in as received: one not in its form does not
		// count, and the list's entries are still read (CB §5.1).
		evaluated, err := time.Parse(time.RFC3339, c.Pins.EvaluationTime)
		require.NoError(t, err)
		opts.RevocationList = &cb.RevocationList{Declaration: l.Declaration, List: []byte(l.OctetsText),
			EvaluatedAt: evaluated}
	}
	for _, m := range c.Pins.VerificationPolicy.CredentialMethods {
		require.Equal(t, credentialMethod, m, "the vectors define one credential method")
		opts.CredentialVerifiers[m] = vectorCredential(c.Pins.TrustPolicy.CredentialIssuers)
	}
	return cb.Verify([]byte(c.Inputs.Binding.OctetsText), times, opts), keys, times
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func TestVectors(t *testing.T) {
	data := readCorpus(t)
	for _, c := range data.Cases {
		t.Run(c.ID, func(t *testing.T) {
			report, keys, _ := runCase(t, c, data.CredentialMethod)
			want := c.Expected.Binding
			// A malformed JWT binding (CB §3.4) names no claim and has no
			// digest: null in the vectors, empty here.
			assert.Equal(t, deref(want.Claim), report.Claim)
			assert.Equal(t, deref(want.BindingDigest), report.BindingDigest)
			if want.Keys != nil || !json.Valid([]byte(c.Inputs.Binding.OctetsText)) {
				// A JWT binding names its keys only once its P-256 key is known (CB §3.4).
				assert.Equal(t, want.Keys, report.Keys)
			}
			if len(want.Keys) == 2 {
				// The halves are under two Ed25519 keys, so check the JWT's own pair in both
				// orders: it applies exactly when the properties say so (CB §6.2).
				p := want.Properties
				own := p[cb.PropertyForm] == er.StatusPass && p[cb.PropertySignatures] == er.StatusPass &&
					p[cb.PropertyWindow] == er.StatusPass && p[cb.PropertyRevocation] != er.StatusFail
				k0, k1 := want.Keys[0], want.Keys[1]
				assert.True(t, report.BindsPair(k1, k0) && report.BindsPair(k0, k1))
				assert.Equal(t, own, report.AppliesTo(k1, k0))
				assert.Equal(t, own, report.AppliesTo(k0, k1))
			}
			assert.Equal(t, want.Properties, report.Properties)
			assert.Equal(t, want.BindsPair, report.BindsPair(keys[0], keys[1]))
			assert.Equal(t, want.Applies, report.AppliesTo(keys[0], keys[1]))
			assert.Equal(t, want.Proves, report.Proves)
			if got := report.RevocationList; got != nil {
				assert.Equal(t, got.Counts, got.Reason == "", "a reason exactly when it does not count")
				got.Reason = "" // a diagnostic, not part of the vectors
			}
			assert.Equal(t, want.RevocationList, report.RevocationList)
			assert.Equal(t, c.Expected.IssuerIndependence, cb.PairIndependence(keys[0], keys[1], report))

			var failed []string
			for p, s := range report.Properties {
				if s == er.StatusFail {
					failed = append(failed, p)
				}
			}
			assert.ElementsMatch(t, c.Expected.Fails, failed)
		})
	}
}

// With no credential verifier passed, a delivered credential is NOT_CHECKED,
// never PASS: the package trusts no issuer of its own.
func TestNoCredentialVerifierIsNotChecked(t *testing.T) {
	data := readCorpus(t)
	for _, c := range data.Cases {
		if c.Inputs.Credential == nil {
			continue
		}
		var times []time.Time
		for _, h := range c.Inputs.Halves {
			var parsed half
			require.NoError(t, json.Unmarshal([]byte(h.OctetsText), &parsed))
			at, _ := time.Parse(time.RFC3339, parsed.IssuedAt)
			times = append(times, at)
		}
		report := cb.Verify([]byte(c.Inputs.Binding.OctetsText), times,
			cb.Options{Credential: []byte(c.Inputs.Credential.OctetsText)})
		assert.Equal(t, er.StatusNotChecked, report.Properties[cb.PropertyCredential], c.ID)
		assert.Equal(t, c.Expected.Binding.Applies, report.Applies(), c.ID)
	}
}
