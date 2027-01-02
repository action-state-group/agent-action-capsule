-- SPDX-License-Identifier: BSD-3-Clause
/-!
Model of `draft-mih-agent-evidence-request-05`. Each doc comment names the
section it follows.
-/

namespace EvidenceRequest

/-- Bytes as sent or received. -/
abbrev Octets := List UInt8

/-- "Values": a digest. The length is not fixed here, so that `Ideal` can be satisfied. -/
structure Digest where
  octets : Octets
  deriving DecidableEq

/-- "Values": a key identifier. -/
structure KeyId where
  octets : Octets
  deriving DecidableEq

/-- "Values": a signature. -/
structure Signature where
  octets : Octets
  deriving DecidableEq

/-- "Values": a time, in seconds since an epoch. -/
abbrev Time := Nat

/-- "Signature Algorithms": the values of `alg`. -/
inductive Alg where
  | ed25519
  | mlDsa65
  | mlDsa87

/-- "Subject": the seven forms. -/
inductive Subject where
  | fullHistory
  | checkpoints
  | checkpointRange (a b : Nat) (h : a ≤ b)
  | record (d : Digest)
  | range (a b : Nat) (h : a ≤ b)
  | correlation (id : String)
  | exchange (half : Digest)

/-- "Coverage": a log size or a time. -/
inductive Freshness where
  | size (n : Nat)
  | time (t : Time)

/-- "Coverage": the attained freshness is of the type asked for and at least as fresh. -/
def Freshness.meets : (attained asked : Freshness) → Prop
  | .size n, .size m => m ≤ n
  | .time t, .time u => u ≤ t
  | _, _ => False

/-- "Coverage": exactly one of the two members. -/
inductive Coverage where
  | expectedPin (d : Digest)
  | minFreshness (f : Freshness)

/-- "Categories": a category set and a non-empty array of distinct names from it. -/
structure Categories where
  set : String
  names : List String
  nonempty : names ≠ []
  nodup : names.Nodup

/-- "The Request". -/
structure Request where
  subject : Subject
  coverage : Coverage
  derivation : Option String
  categories : Option Categories
  deadline : Option Time
  nonce : Option String
  route : Option String

/-- "Artifact Envelope Members": the `anchor` member. -/
structure Anchor where
  digest : Digest
  freshness : Option Freshness

/-- "Artifact Envelope Members": the signed members. -/
structure EnvelopeBody where
  alg : Option Alg
  requestDigest : Digest
  subject : Subject
  derivation : Option String
  anchor : Anchor
  artifactDigest : Digest
  /-- The `kind` and `digest` of each item of verification material. -/
  verification : Option (List (String × Digest))
  responder : KeyId
  issuedAt : Time

/-- "Artifact Envelope Members": the signed members and those outside the signature. -/
structure Envelope where
  body : EnvelopeBody
  sig : Signature
  artifact : Octets
  verificationContent : Option (List Octets)

/-- "Signed Refusal Members": the signed members. -/
structure RefusalBody where
  alg : Option Alg
  requestDigest : Digest
  reason : String
  issuedAt : Time

/-- "Signed Refusal Members": `keyId` is outside the signature. -/
structure Refusal where
  body : RefusalBody
  keyId : KeyId
  sig : Signature
  detail : Option String

/-- "The Signed Refusal": the registered reason tokens. -/
def registeredReasons : List String :=
  ["not_authorized", "no_such_subject", "coverage_unsatisfiable",
   "derivation_unsupported", "policy_declined", "deadline_unmet",
   "request_malformed", "retention_expired", "capacity_exceeded",
   "request_unauthenticated"]

/-- "Recorded Absence": the requester's own record. Nobody sends or signs it. -/
structure AbsenceRecord where
  requestDigest : Digest
  route : Option String
  windowOpened : Time
  windowClosed : Time

/-- "Interaction Outcomes": exactly one of three. A pending request has no outcome. -/
inductive Outcome where
  | artifact (e : Envelope)
  | refusal (r : Refusal)
  | absence (a : AbsenceRecord)

/--
"Signing Input": what a responder signs. JCS gives the signed members one
serialization and the two member sets differ, so the members stand for the octets.
-/
inductive SignedObject where
  | envelope (b : EnvelopeBody)
  | refusal (b : RefusalBody)

/-- The hash, request decoding, signature check and evidence mechanism, all left abstract. -/
structure Mechanism where
  /-- "Request Digest" and "Values". -/
  sha256 : Octets → Digest
  /-- "The Request": `none` when the octets are not a well-formed request. -/
  parse : Octets → Option Request
  /-- "Signature Algorithms". -/
  sigVerifies : Alg → KeyId → SignedObject → Signature → Prop
  /-- "Artifact Envelope Members", check 6. -/
  materialVerifies : Envelope → Prop

/-- "Artifact Envelope Members", check 5: the anchor is the one the request asked for. -/
def Coverage.metBy : Coverage → Anchor → Prop
  | .expectedPin p, a => a.digest = p
  | .minFreshness asked, a => ∃ attained, a.freshness = some attained ∧ attained.meets asked

/--
"Artifact Envelope Members": the six checks of a requester that sent the octets
`ro` of the request `q` and accepts the keys `accepts` for the responder. The types
carry the rest of check 1.
-/
structure EnvelopeChecked (M : Mechanism) (accepts : KeyId → Prop) (ro : Octets) (q : Request)
    (e : Envelope) : Prop where
  check1_freshness : ∀ p, q.coverage = .expectedPin p → e.body.anchor.freshness = none
  check1_content : e.verificationContent.isSome = e.body.verification.isSome
  check2 : e.body.requestDigest = M.sha256 ro
  check3_sig :
    M.sigVerifies (e.body.alg.getD .ed25519) e.body.responder (.envelope e.body) e.sig
  check3_key : accepts e.body.responder
  check4_artifact : e.body.artifactDigest = M.sha256 e.artifact
  /-- Equal lists have equal lengths and equal digests at each index. -/
  check4_material :
    (e.body.verification.getD []).map Prod.snd = (e.verificationContent.getD []).map M.sha256
  check5_subject : e.body.subject = q.subject
  check5_derivation : e.body.derivation = q.derivation
  check5_coverage : q.coverage.metBy e.body.anchor
  check6 : M.materialVerifies e

/--
"Signed Refusal Members": the four checks. None of them reads the parsed request.
The types carry check 1.
-/
structure RefusalChecked (M : Mechanism) (accepts : KeyId → Prop) (ro : Octets)
    (r : Refusal) : Prop where
  check2 : r.body.requestDigest = M.sha256 ro
  check3_sig : M.sigVerifies (r.body.alg.getD .ed25519) r.keyId (.refusal r.body) r.sig
  check3_key : accepts r.keyId
  check4 : r.body.reason ∈ registeredReasons

/-- "Interaction Outcomes": the outcome stands for the request `q`, sent as `ro`. -/
def OutcomeChecked (M : Mechanism) (accepts : KeyId → Prop) (ro : Octets) (q : Request) :
    Outcome → Prop
  | .artifact e => EnvelopeChecked M accepts ro q e
  | .refusal r => RefusalChecked M accepts ro r
  | .absence a => a.requestDigest = M.sha256 ro

/-- "Responder Keys" and "Categories": one responder. -/
structure Responder where
  /-- The keys that are this responder's. -/
  owns : KeyId → Prop
  /-- The objects this responder signed, and under which key. -/
  issued : KeyId → SignedObject → Prop
  /-- "Caller Invariance": honored alike for every requester that sends the same value. -/
  honors : Categories → Bool

/-- "Caller Invariance": what the artifact may depend on. -/
structure Question where
  subject : Subject
  derivation : Option String
  categories : Option Categories
  anchor : Digest

/-- "Caller Invariance": the question `q` asks under an anchor, with `categories` only if honored. -/
def Responder.question (R : Responder) (q : Request) (anchor : Digest) : Question where
  subject := q.subject
  derivation := q.derivation
  categories := q.categories.filter R.honors
  anchor := anchor

/-- The responder signed `b` under its own key, in answer to the request `q`. -/
structure Responder.Answered (R : Responder) (M : Mechanism) (q : Request)
    (b : EnvelopeBody) : Prop where
  owns : R.owns b.responder
  issued : R.issued b.responder (.envelope b)
  request : ∃ ro, M.parse ro = some q ∧ M.sha256 ro = b.requestDigest

/--
"Caller Invariance": the MUST. Envelopes the responder signed for the same question
name the same artifact digest.
-/
def Responder.Invariant (M : Mechanism) (R : Responder) : Prop :=
  ∀ q₁ q₂ b₁ b₂, R.Answered M q₁ b₁ → R.Answered M q₂ b₂ →
    R.question q₁ b₁.anchor.digest = R.question q₂ b₂.anchor.digest →
    b₁.artifactDigest = b₂.artifactDigest

/-- "Caller Invariance": the MUST in its other form, the artifact as a function of the question. -/
def Responder.Deterministic (M : Mechanism) (R : Responder) (artifactFor : Question → Octets) :
    Prop :=
  ∀ q b, R.Answered M q b →
    b.artifactDigest = M.sha256 (artifactFor (R.question q b.anchor.digest))

/-- The cryptographic assumptions, as hypotheses and not as Lean axioms. -/
structure Ideal (M : Mechanism) (R : Responder) : Prop where
  /-- No two octet strings have one digest. -/
  sha256_inj : ∀ x y, M.sha256 x = M.sha256 y → x = y
  /-- What verifies under a key of the responder was signed by the responder. -/
  unforgeable : ∀ a k m s, R.owns k → M.sigVerifies a k m s → R.issued k m

end EvidenceRequest
