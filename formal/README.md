# Lean model: Evidence Request non-equivocation

This directory holds a Lean 4 model of the replies in the Evidence Request draft, and a proof that two replies to one question cannot disagree unless the responder broke Caller Invariance.

**Revision modelled:** [`spec/draft-mih-agent-evidence-request-05.md`](../spec/draft-mih-agent-evidence-request-05.md) at commit `297804cf45d042c62bf785be60dbb67bd7690d45`. Revision -05 was not posted at that commit, so its text can still change. The draft is the source of truth. Where the model and the draft disagree, the model is wrong or the draft has a gap.

This is part 1 of [#869](https://github.com/action-state-group/agent-action-capsule/issues/869). The Class 1 check function and the generated vectors are part 2 and are not here.

## Build

Install [elan](https://github.com/leanprover/elan). It reads the Lean version from `lean-toolchain`. The project has no other dependency.

```bash
cd formal
lake build
```

The build fails if a proof is incomplete or uses an axiom that the `#print axioms` checks do not list.

## What is proved

| Theorem | Statement |
|---|---|
| `non_equivocation` | Two checked outcomes for one question under one anchor agree: the artifact bytes are identical, or one outcome is a refusal with a registered reason, or one is an absence. |
| `non_equivocation_pinned` | The same, for two requests with the same `expected_pin`. The anchors are then equal by check 5, so equality is not assumed. |
| `divergence_proves_violation` | Two checked envelopes with different artifact bytes for one question show that the responder broke Caller Invariance. This theorem does not assume that the responder conforms. |
| `same_categories_decides` | The same, for two requests with the same `categories` value. You do not need to know whether the responder honors it. |
| `deterministic_invariant` | An artifact that is a function of the question satisfies Caller Invariance. |
| `categories_ambiguous` | When the requests differ in `categories`, the same evidence fits a responder that conforms and one that does not. |
| `refusal_beside_artifact` | A conforming responder can grant one requester and refuse another. |

A proof cannot stop a dishonest responder. `non_equivocation` is about a responder that follows §6, and `divergence_proves_violation` is what two requesters can show about one that does not.

## What is assumed

The assumptions are hypotheses of the theorems, not Lean `axiom`s, so each theorem states what it uses.

- **SHA-256** has no collisions (`Ideal.sha256_inj`). `Digest` wraps octets of any length, because an injective function into 32-byte digests does not exist and assuming one would prove anything.
- **Signatures** cannot be forged (`Ideal.unforgeable`). A signature that verifies under a key of the responder is on an object that the responder issued. This covers Ed25519 and both ML-DSA algorithms.
- **JCS** is canonical. The model signs the member values themselves, not their JCS octets, so two different bodies never have one signing input.
- **Keys.** Each requester accepts only keys that belong to the one responder (§10). The draft does not say how two requesters learn that two keys belong to the same responder.

`Witness.lean` builds a concrete instance that satisfies these assumptions together.

## Definitions and the sections they model

| Definition | Section of -05 |
|---|---|
| `Request` | §3 The Request |
| `Subject` | §3.1 Subject |
| `Coverage`, `Freshness`, `Freshness.meets` | §3.2 Coverage |
| `Categories`, `Responder.honors` | §3.9 Categories |
| `Outcome` | §4 Interaction Outcomes |
| `registeredReasons` | §4.2 The Signed Refusal |
| `AbsenceRecord` | §4.4 Recorded Absence |
| `Digest`, `KeyId`, `Signature`, `Time` | §5.1 Values |
| `Alg` | §5.2 Signature Algorithms |
| `Mechanism.sha256`, `Mechanism.parse` | §5.3 Request Digest, §3 The Request |
| `SignedObject` | §5.4 Signing Input |
| `EnvelopeBody`, `Envelope`, `Anchor`, `EnvelopeChecked` | §5.6 Artifact Envelope Members |
| `RefusalBody`, `Refusal`, `RefusalChecked` | §5.7 Signed Refusal Members |
| `Question`, `Responder.Invariant`, `Responder.Deterministic` | §6 Caller Invariance |
| `Responder.owns` | §10 Responder Keys |

## Readings the draft does not state

- **Honored categories are not in the envelope.** §6 makes them part of the question, but no signed member says whether the responder honored them. `categories_ambiguous` is the counterexample ([#1280](https://github.com/action-state-group/agent-action-capsule/issues/1280)).
- **A pin to the requester's own exchange half** does not fix which records the responder holds ([#1278](https://github.com/action-state-group/agent-action-capsule/issues/1278)). The model follows §6 and takes the artifact as fixed by the question.
- **A receipt that arrives later** changes the bytes of a history card under the same anchor ([#1279](https://github.com/action-state-group/agent-action-capsule/issues/1279)). The model makes the same choice here.
- **A malformed `categories` value** is ignored by a responder that does not implement the field (§3.9), and the request is still answered. `Mechanism.parse` must return such a request with no `categories` for the theorems to cover it.
- **The same question** means equal values. Two `names` arrays in a different order are two questions, which §3.9 leaves open. A derivation token and the digest of its definition are two questions.
- **The same anchor** means an equal `anchor.digest`. `anchor.freshness` is not compared, because its type follows the request.
- **Any registered reason can stand beside an artifact.** §4.2 says that the same request "MAY be answered differently as policy or evidence changes", so the model does not judge whether the reason was true. §9 decides separately whether a refusal breaks a retention commitment.

## What is not modelled

- The JSON and CBOR encodings, the transport bindings, and members that a profile adds to the signing input.
- Whether the verification material verifies the artifact (check 6). It is the parameter `Mechanism.materialVerifies`, and no proof uses it.
- Anchor consistency (§6). Two anchors on different forks are two questions here.
- Pending (§4.3), which is not an outcome.
