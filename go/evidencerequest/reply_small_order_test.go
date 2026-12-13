// SPDX-License-Identifier: Apache-2.0

package evidencerequest_test

import (
	"context"
	"encoding/hex"
	"testing"

	er "github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/action-state-group/agent-action-capsule/go/internal/ed25519strict/ed25519stricttest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// #322: a small-order responder key verifies a forged signature over any
// message under crypto/ed25519, so every reply verifier refuses the key. The
// signer's own signature still verifies (the control in each case).
func TestReplyVerifiersRefuseSmallOrderKey(t *testing.T) {
	identityHex := hex.EncodeToString(ed25519stricttest.IdentityKey)
	forgery := hex.EncodeToString(ed25519stricttest.IdentityKeyForgery())

	assert.ErrorIs(t, er.VerifySignature(identityHex, []byte("any message"), ed25519stricttest.IdentityKeyForgery()), er.ErrInvalid)

	s, keyID := signer(t, 3)
	refusal, err := er.Refusal{RequestDigest: digestOf("req"), Reason: er.ReasonRequestMalformed, IssuedAt: "2026-09-28T00:00:00Z", KeyID: keyID}.Sign(context.Background(), s)
	require.NoError(t, err)
	require.NoError(t, refusal.VerifyUnder(er.ProfileIDv2))
	forgedRefusal := refusal
	forgedRefusal.KeyID, forgedRefusal.Sig = identityHex, forgery
	assert.ErrorIs(t, forgedRefusal.VerifyUnder(er.ProfileIDv2), er.ErrInvalid)
	reply, err := er.EncodeReply(er.MediaTypeJSON, nil, &forgedRefusal)
	require.NoError(t, err)
	assert.False(t, er.CheckRefusalUnder(reply.Message, er.ProfileIDv2).SignatureValid)

	size := uint64(1)
	artifact := []byte(`{"records":[]}`)
	envelope, err := er.Envelope{
		Profile: er.ProfileID, RequestDigest: digestOf("req"), Subject: er.Subject{Kind: er.SubjectRange, Range: [2]uint64{0, 1}},
		Anchor: er.Anchor{Digest: digestOf("anchor"), FreshnessSize: &size}, ArtifactDigest: er.Digest(artifact),
		Responder: keyID, IssuedAt: "2026-09-28T00:00:00Z", Artifact: artifact,
	}.Sign(context.Background(), s)
	require.NoError(t, err)
	require.NoError(t, envelope.Verify())
	forgedEnvelope := envelope
	forgedEnvelope.Responder, forgedEnvelope.Sig = identityHex, forgery
	assert.ErrorIs(t, forgedEnvelope.Verify(), er.ErrInvalid)
}
