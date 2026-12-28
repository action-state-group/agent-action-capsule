// SPDX-License-Identifier: BSD-3-Clause
package settlement

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"filippo.io/edwards25519"
	"github.com/action-state-group/agent-action-capsule/go/internal/ed25519strict/ed25519stricttest"
	"github.com/stretchr/testify/require"
)

func observedLeg(overrides map[string]interface{}) map[string]interface{} {
	leg := map[string]interface{}{
		"version": "0", "leg": "payer_observed", "sealer_role": "payer", "terms_ref": hex64("0"),
		"amount":      map[string]interface{}{"value": "15", "assetCode": "USD", "assetScale": json.Number("2")},
		"payment_ref": map[string]interface{}{"type": "acp.order_id", "value": "o-1"}, "status": "settled",
		"observed_at": "2026-10-15T00:00:00Z",
	}
	for name, value := range overrides {
		leg[name] = value
	}
	return leg
}

func hex64(digit string) string {
	out := ""
	for range 64 {
		out += digit
	}
	return out
}

func TestStructureFailures(t *testing.T) {
	require.Empty(t, StructureFailures(observedLeg(nil)))
	require.Equal(t, []string{"settlement_malformed"}, StructureFailures(nil))
	require.Equal(t, []string{"leg_role_mismatch", "amount_not_exact"}, StructureFailures(observedLeg(map[string]interface{}{
		"sealer_role": "payee", "amount": map[string]interface{}{"value": "1.5", "assetCode": "USD", "assetScale": json.Number("2")},
	})))
	for name, amount := range map[string]map[string]interface{}{
		"value with newline": {"value": "15\n", "assetCode": "USD", "assetScale": json.Number("2")},
		"float assetScale":   {"value": "1", "assetCode": "USD", "assetScale": json.Number("2.0")},
	} {
		require.Equal(t, []string{"amount_not_exact"}, StructureFailures(observedLeg(map[string]interface{}{"amount": amount})), name)
	}
	wrapped := func(entry map[string]interface{}) map[string]interface{} {
		return observedLeg(map[string]interface{}{"wrapped": []interface{}{entry}})
	}
	for name, leg := range map[string]map[string]interface{}{
		"terms_ref with newline":   observedLeg(map[string]interface{}{"terms_ref": hex64("0") + "\n"}),
		"observed_at with newline": observedLeg(map[string]interface{}{"observed_at": "2026-10-15T00:00:00Z\n"}),
		"non-ASCII digits":         observedLeg(map[string]interface{}{"observed_at": "２０２6-10-15T00:00:00Z"}),
		"null payment_ref":         observedLeg(map[string]interface{}{"payment_ref": nil}),
		"null wrapped":             observedLeg(map[string]interface{}{"wrapped": nil}),
		"unknown member":           observedLeg(map[string]interface{}{"extra": true}),
		"qualifier missing":        observedLeg(map[string]interface{}{"payment_ref": map[string]interface{}{"type": "x402.transaction", "value": "0x1"}}),
		"non-string wrapped type":  wrapped(map[string]interface{}{"type": []interface{}{"x402.offer"}, "digest_alg": "SHA-256", "digest": hex64("0")}),
		"non-string content":       wrapped(map[string]interface{}{"type": "x402.offer", "digest_alg": "SHA-256", "digest": hex64("0"), "content": json.Number("7")}),
		"non-string direction": {"version": "0", "leg": "delivered", "sealer_role": "payer", "terms_ref": hex64("0"),
			"observed_at": "2026-10-15T00:00:00Z", "delivery": map[string]interface{}{"direction": []interface{}{"received"}}},
	} {
		require.Equal(t, []string{"settlement_malformed"}, StructureFailures(leg), name)
	}
	require.Empty(t, StructureFailures(observedLeg(map[string]interface{}{"payment_ref": map[string]interface{}{"type": "x-private", "value": "1", "other": "x"}})),
		"an unregistered type has no qualifier rule")
}

func TestAmountOK(t *testing.T) {
	require.True(t, AmountOK(map[string]interface{}{"value": "0", "assetCode": "X", "assetScale": json.Number("255")}))
	for _, bad := range []map[string]interface{}{
		{"value": "01", "assetCode": "X", "assetScale": json.Number("0")},
		{"value": "1", "assetCode": "", "assetScale": json.Number("0")},
		{"value": "1", "assetCode": "X", "assetScale": json.Number("256")},
		{"value": "1", "assetCode": "X", "assetScale": true},
		{"value": "1", "assetCode": "X", "assetScale": json.Number("0"), "extra": 1},
	} {
		require.False(t, AmountOK(bad), bad)
	}
}

func TestNonObjectInputsAreReportedNotPanics(t *testing.T) {
	report := Verify(Input{Capsules: []interface{}{nil, "x", map[string]interface{}{"capsule_id": json.Number("1")}}})
	require.False(t, report.Conforming)
	require.Equal(t, Entry{Records: []*string{nil}, Code: "capsule_invalid"}, report.Failures[0])
	require.Equal(t, Entry{Records: []*string{nil}, Code: "capsule_invalid"}, report.Failures[1])
	data, err := json.Marshal(report)
	require.NoError(t, err)
	var decoded map[string]interface{}
	require.NoError(t, json.Unmarshal(data, &decoded))
	// SAFETY: report.Failures, asserted above, marshals to an array of objects.
	require.Equal(t, []interface{}{nil}, decoded["failures"].([]interface{})[0].(map[string]interface{})["records"])
	require.Equal(t, false, decoded["key_policy_applied"])
	require.Equal(t, []interface{}{}, decoded["settlements"])
}

func TestWrappedContentIsCanonicalBase64URL(t *testing.T) {
	octets := []byte("hi")
	sum := sha256.Sum256(octets)
	digest := hex.EncodeToString(sum[:])
	leg := func(content string) map[string]interface{} {
		return map[string]interface{}{"sealer_role": "payer", "wrapped": []interface{}{
			map[string]interface{}{"type": "x402.offer", "digest_alg": "SHA-256", "digest": digest, "content": content},
		}}
	}
	require.Empty(t, wrappedFailures(readMember(leg(base64.RawURLEncoding.EncodeToString(octets))), signer{}, nil))
	for _, bad := range []string{"aGk=", "aGl", "aG k"} {
		require.Equal(t, []string{"wrapped_digest_mismatch"}, wrappedFailures(readMember(leg(bad)), signer{}, nil), bad)
	}
}

func TestUndecodableContentMatchesNotEvenTheEmptyDigest(t *testing.T) {
	empty := sha256.Sum256(nil)
	s := map[string]interface{}{"sealer_role": "payer", "wrapped": []interface{}{
		map[string]interface{}{"type": "x402.offer", "digest_alg": "SHA-256", "digest": hex.EncodeToString(empty[:]), "content": "a="},
	}}
	require.Equal(t, []string{"wrapped_digest_mismatch"}, wrappedFailures(readMember(s), signer{}, nil))
	// SAFETY: s is the literal above: wrapped is an array holding one map.
	s["wrapped"].([]interface{})[0].(map[string]interface{})["content"] = ""
	require.Empty(t, wrappedFailures(readMember(s), signer{}, nil), "empty content is the empty bytes")
}

func TestRegisteredQualifiersAreStrings(t *testing.T) {
	ref := func(network interface{}) map[string]interface{} {
		return observedLeg(map[string]interface{}{"payment_ref": map[string]interface{}{"type": "x402.transaction", "value": "0x1", "network": network}})
	}
	require.Empty(t, StructureFailures(ref("eip155:8453")))
	for _, bad := range []interface{}{json.Number("8453"), nil, []interface{}{"eip155:8453"}, true} {
		require.Equal(t, []string{"settlement_malformed"}, StructureFailures(ref(bad)), bad)
	}
}

func TestWrappedResigned(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"scheme":"exact"}`))
	signature := ed25519.Sign(private, []byte(header+"."+payload))
	jws := []byte(header + "." + payload + "." + base64.RawURLEncoding.EncodeToString(signature) + "~")
	sum := sha256.Sum256(jws)
	digest := hex.EncodeToString(sum[:])
	s := map[string]interface{}{"sealer_role": "payer", "wrapped": []interface{}{
		map[string]interface{}{"type": "x402.offer", "digest_alg": "SHA-256", "digest": digest},
	}}
	objects := map[string][]byte{digest: jws}
	require.Equal(t, []string{"wrapped_resigned"}, wrappedFailures(readMember(s), signer{id: hex.EncodeToString(public)}, objects))
	require.Empty(t, wrappedFailures(readMember(s), signer{id: hex64("a")}, objects), "another key")
	// An SD-JWT with a disclosure: only the issuer JWS before the first ~ is signed.
	withDisclosure := append(append([]byte(nil), jws...), "WyJzYWx0IiwiYSIsMV0~"...)
	withSum := sha256.Sum256(withDisclosure)
	withDigest := hex.EncodeToString(withSum[:])
	withS := map[string]interface{}{"sealer_role": "payer", "wrapped": []interface{}{
		map[string]interface{}{"type": "x402.offer", "digest_alg": "SHA-256", "digest": withDigest},
	}}
	require.Equal(t, []string{"wrapped_resigned"}, wrappedFailures(readMember(withS), signer{id: hex.EncodeToString(public)}, map[string][]byte{withDigest: withDisclosure}))
	require.Equal(t, "exact", x402Scheme([]member{readMember(s)}, objects), "a JWS offer's payload")
	require.Empty(t, x402Scheme([]member{readMember(s)}, map[string][]byte{digest: jws[:len(jws)-1]}), "octets of another digest")
}

func TestX402Scheme(t *testing.T) {
	offer := []byte(`{"payload":{"scheme":"exact"}}`)
	sum := sha256.Sum256(offer)
	digest := hex.EncodeToString(sum[:])
	s := map[string]interface{}{"wrapped": []interface{}{
		map[string]interface{}{"type": "x402.offer", "digest_alg": "SHA-256", "digest": digest},
	}}
	require.Equal(t, "exact", x402Scheme([]member{readMember(s)}, map[string][]byte{digest: offer}))
	require.Empty(t, x402Scheme([]member{readMember(s)}, nil), "octets not held")
}

func TestAmountsCompareByValueAcrossScales(t *testing.T) {
	a := map[string]interface{}{"value": "15", "assetCode": "USD", "assetScale": json.Number("1")}
	b := map[string]interface{}{"value": "150", "assetCode": "USD", "assetScale": json.Number("2")}
	require.True(t, amountsEqual(readAmount(a), readAmount(b)))
	b["assetCode"] = "EUR"
	require.False(t, amountsEqual(readAmount(a), readAmount(b)))
	require.True(t, jsonEqual(json.Number("1"), json.Number("1.0")))
	require.False(t, jsonEqual(json.Number("1"), "1"))
}

func TestOptionalMembersHaveTheDraftTypes(t *testing.T) {
	delivered := func(delivery map[string]interface{}) map[string]interface{} {
		d := map[string]interface{}{"direction": "sent", "carrier": "post"}
		for name, value := range delivery {
			d[name] = value
		}
		return map[string]interface{}{"version": "0", "leg": "delivered", "sealer_role": "payee", "terms_ref": hex64("0"),
			"observed_at": "2026-10-15T00:00:00Z", "delivery": d}
	}
	require.Empty(t, StructureFailures(delivered(map[string]interface{}{
		"tracking_digest": hex64("a"), "address_digest": hex64("b"), "status": "in_transit",
		"shipped_at": "2026-10-14T00:00:00Z", "delivered_at": "2026-10-15T00:00:00.5Z",
	})))
	for name, delivery := range map[string]map[string]interface{}{
		"carrier not a string":      {"carrier": json.Number("1")},
		"tracking_digest uppercase": {"tracking_digest": hex64("A")},
		"address_digest short":      {"address_digest": "ab"},
		"status unknown":            {"status": "lost"},
		"status not a string":       {"status": []interface{}{"pending"}},
		"shipped_at not UTC":        {"shipped_at": "2026-10-14T00:00:00+01:00"},
		"delivered_at a number":     {"delivered_at": json.Number("1")},
	} {
		require.Equal(t, []string{"settlement_malformed"}, StructureFailures(delivered(delivery)), name)
	}

	terms := map[string]interface{}{"version": "0", "leg": "terms", "sealer_role": "payee",
		"amount": map[string]interface{}{"value": "1", "assetCode": "USD", "assetScale": json.Number("0")}, "valid_until": "2026-10-15T00:00:00Z"}
	require.Empty(t, StructureFailures(terms))
	for _, bad := range []interface{}{"2026-10-15", "2026-10-15T00:00:00Z\n", json.Number("1"), nil} {
		terms["valid_until"] = bad
		require.Equal(t, []string{"settlement_malformed"}, StructureFailures(terms), bad)
	}
}

func TestAmountsOfAnyLengthCompareExactly(t *testing.T) {
	long := "1"
	for range 5000 {
		long += "0"
	}
	amount := func(value string, scale string) map[string]interface{} {
		return map[string]interface{}{"value": value, "assetCode": "X", "assetScale": json.Number(scale)}
	}
	require.True(t, AmountOK(amount(long, "0")))
	require.True(t, amountsEqual(readAmount(amount(long, "0")), readAmount(amount(long+"00", "2"))))
	require.False(t, amountsEqual(readAmount(amount(long, "0")), readAmount(amount(long+"01", "2"))))
	paid := readAmount(amount(long, "0"))
	nines := ""
	for range 5001 {
		nines += "9"
	}
	received := *readAmount(amount(nines, "1"))
	require.True(t, amountRuleHolds(paid, received, *readAmount(amount("1", "1"))), "10^5000 = (10^5000 - 0.1) + 0.1")
	require.False(t, amountRuleHolds(paid, received, *readAmount(amount("2", "1"))))
}

func TestDeeplyNestedX402ObjectsFailCleanly(t *testing.T) {
	deep := []byte(`{"payload":` + strings.Repeat("[", 1_000_000) + strings.Repeat("]", 1_000_000) + `}`)
	jws := []byte(base64.RawURLEncoding.EncodeToString([]byte("{}")) + "." + base64.RawURLEncoding.EncodeToString(deep[11:len(deep)-1]) + ".sig")
	for name, octets := range map[string][]byte{"EIP-712 offer": deep, "JWS offer": jws} {
		sum := sha256.Sum256(octets)
		digest := hex.EncodeToString(sum[:])
		for _, kind := range []string{"x402.offer", "x402.payment-payload"} {
			s := map[string]interface{}{"wrapped": []interface{}{
				map[string]interface{}{"type": kind, "digest_alg": "SHA-256", "digest": digest},
			}}
			require.Empty(t, x402Scheme([]member{readMember(s)}, map[string][]byte{digest: octets}), name+" "+kind)
		}
	}
}

func TestUTCTimesNameARealInstant(t *testing.T) {
	for _, good := range []string{
		"2026-10-15T00:00:00Z", "2024-02-29T23:59:59Z", "2000-02-29T12:00:00.5Z", "0000-02-29T00:00:00Z",
		"2026-12-31T23:59:59.999999Z", "2026-01-31T00:00:00Z", "2026-04-30T00:00:00Z",
	} {
		require.True(t, utcTimeOK(good), good)
	}
	for _, bad := range []interface{}{
		"2026-13-01T00:00:00Z", "2026-00-01T00:00:00Z", "2026-01-00T00:00:00Z", "2026-02-29T00:00:00Z",
		"1900-02-29T00:00:00Z", "2026-04-31T00:00:00Z", "2026-01-32T00:00:00Z", "2026-10-15T24:00:00Z",
		"2026-10-15T23:60:00Z", "2026-12-31T23:59:60Z", "2026-10-15T00:00:00+00:00", json.Number("1"), nil,
	} {
		require.False(t, utcTimeOK(bad), bad)
	}

	// Each settlement time member holds to it.
	require.Equal(t, []string{"settlement_malformed"}, StructureFailures(observedLeg(map[string]interface{}{"observed_at": "2026-02-30T00:00:00Z"})))
	terms := map[string]interface{}{"version": "0", "leg": "terms", "sealer_role": "payee",
		"amount": map[string]interface{}{"value": "1", "assetCode": "USD", "assetScale": json.Number("0")}, "valid_until": "2026-12-31T23:59:60Z"}
	require.Equal(t, []string{"settlement_malformed"}, StructureFailures(terms))
	for _, name := range []string{"shipped_at", "delivered_at"} {
		leg := map[string]interface{}{"version": "0", "leg": "delivered", "sealer_role": "payee", "terms_ref": hex64("0"),
			"observed_at": "2026-10-15T00:00:00Z", "delivery": map[string]interface{}{"direction": "sent", "carrier": "post", name: "2026-06-31T00:00:00Z"}}
		require.Equal(t, []string{"settlement_malformed"}, StructureFailures(leg), name)
	}
}

// The wrapped_resigned check counts a wrapped JWS as the leg key's own under
// the cofactored equation with any canonical R (settlement -01, Section
// "Wrapping Existing Signed Objects", rule 3). A key holder's identity-R and
// mixed-order-R signatures count, though strict Ed25519 refuses them; the
// identity key's forgery, which anyone can make, does not, nor does a
// non-canonical R, an S at or above L or another key's signature.
func TestJWSVerifiesReadsReSigning(t *testing.T) {
	b64 := base64.RawURLEncoding.EncodeToString
	signingInput := []byte(b64([]byte(`{"alg":"EdDSA"}`)) + "." + b64([]byte(`{}`)))
	compact := func(signature []byte) []byte { return []byte(string(signingInput) + "." + b64(signature)) }

	identity := ed25519stricttest.IdentityKey
	forged := ed25519stricttest.IdentityKeyForgery()
	require.True(t, ed25519.Verify(identity, signingInput, forged))
	require.False(t, jwsVerifies(compact(forged), hex.EncodeToString(identity)))

	_, private, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	// SAFETY: ed25519.PrivateKey.Public returns an ed25519.PublicKey.
	public := private.Public().(ed25519.PublicKey)
	publicHex := hex.EncodeToString(public)
	require.True(t, jwsVerifies(compact(ed25519.Sign(private, signingInput)), publicHex))
	smallR := ed25519stricttest.IdentityR(private, signingInput)
	require.True(t, ed25519.Verify(public, signingInput, smallR))
	require.True(t, jwsVerifies(compact(smallR), publicHex))

	mixedR := mixedOrderR(t, private, signingInput)
	require.False(t, ed25519.Verify(public, signingInput, mixedR), "the cofactorless equation fails")
	require.True(t, jwsVerifies(compact(mixedR), publicHex))

	_, other, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	require.False(t, jwsVerifies(compact(ed25519.Sign(other, signingInput)), publicHex))

	// R the identity with the sign bit set (x = 0 cannot carry it), and S + L.
	signBit := append([]byte(nil), smallR...)
	signBit[31] |= 0x80
	require.False(t, jwsVerifies(compact(signBit), publicHex))
	require.False(t, jwsVerifies(compact(addL(t, smallR)), publicHex))
	// R = p + 1 encodes the identity with y not below p.
	nonCanonical := append(hexBytes(t, "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"), smallR[32:]...)
	require.False(t, jwsVerifies(compact(nonCanonical), publicHex))
}

func hexBytes(t *testing.T, s string) []byte {
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

// addL adds the group order L to the little-endian scalar in the last 32
// octets of a signature, which stays below 2^256 for any S < L.
func addL(t *testing.T, signature []byte) []byte {
	l := hexBytes(t, "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
	out := append([]byte(nil), signature...)
	carry := 0
	for i := 0; i < 32; i++ {
		v := int(out[32+i]) + int(l[i]) + carry
		out[32+i], carry = byte(v), v>>8
	}
	return out
}

// mixedOrderR signs message under key with R = [r]B + T, T a point of order
// 8, and S = r + k·a mod L: the cofactored equation holds and the
// cofactorless one does not. Only the key's holder can make it.
func mixedOrderR(t *testing.T, key ed25519.PrivateKey, message []byte) []byte {
	h := sha512.Sum512(key.Seed())
	a, err := edwards25519.NewScalar().SetBytesWithClamping(h[:32])
	require.NoError(t, err)
	nonce := sha512.Sum512(append([]byte("mixed-order R nonce"), message...))
	r, err := edwards25519.NewScalar().SetUniformBytes(nonce[:])
	require.NoError(t, err)
	torsion, err := new(edwards25519.Point).SetBytes(hexBytes(t, "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"))
	require.NoError(t, err)
	R := new(edwards25519.Point).Add(new(edwards25519.Point).ScalarBaseMult(r), torsion).Bytes()
	digest := sha512.New()
	digest.Write(R)
	// SAFETY: ed25519.PrivateKey.Public returns an ed25519.PublicKey.
	digest.Write(key.Public().(ed25519.PublicKey))
	digest.Write(message)
	k, err := edwards25519.NewScalar().SetUniformBytes(digest.Sum(nil))
	require.NoError(t, err)
	S := edwards25519.NewScalar().MultiplyAdd(k, a, r)
	return append(R, S.Bytes()...)
}

func TestEnvelopeSignatureIsHexPairs(t *testing.T) {
	for _, bad := range []interface{}{"", " d2", "d2 84", "d", "zz", json.Number("1"), nil} {
		key, failure := envelopeSigner(bad, hex64("0"), nil)
		require.Empty(t, key.id, bad)
		require.Equal(t, "envelope_invalid", failure, bad)
	}
}

// An unregistered type's own members are part of the reference compared between
// a side's heads; no vector carries one.
func TestUnregisteredPaymentRefMembersAreCompared(t *testing.T) {
	ref := func(extra interface{}) *paymentRef {
		return readMember(map[string]interface{}{"payment_ref": map[string]interface{}{"type": "x-private", "value": "1", "extra": extra}}).paymentRef
	}
	require.True(t, samePaymentRef(ref(json.Number("1")), ref(json.Number("1.0"))))
	require.False(t, samePaymentRef(ref("a"), ref("b")))
	require.False(t, samePaymentRef(ref(nil), readMember(map[string]interface{}{
		"payment_ref": map[string]interface{}{"type": "x-private", "value": "1"}}).paymentRef))
}

// Members is exported, so a caller can make a member optional: an absent
// amount equals nothing, and an absent payment_ref only another absent one.
func TestAbsentAmountAndPaymentRef(t *testing.T) {
	one := readAmount(map[string]interface{}{"value": "1", "assetCode": "USD", "assetScale": json.Number("0")})
	require.False(t, amountsEqual(nil, one))
	require.False(t, amountsEqual(one, nil))
	require.False(t, amountRuleHolds(nil, *one, *one))
	require.True(t, samePaymentRef(nil, nil))
	require.False(t, samePaymentRef(nil, &paymentRef{}))
}
