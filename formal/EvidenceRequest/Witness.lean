-- SPDX-License-Identifier: BSD-3-Clause
import EvidenceRequest.NonEquivocation

/-! Small concrete instances. They show that the hypotheses can hold together. -/

namespace EvidenceRequest
namespace Witness

def key : KeyId := ⟨[7]⟩
def pin : Digest := ⟨[9]⟩
def accepts (k : KeyId) : Prop := k = key

/-- Two requests that differ in `categories` and in the nonce, sent as the octets `[1]` and `[2]`. -/
def request (categories : Option Categories) (nonce : String) : Request where
  subject := .fullHistory
  coverage := .expectedPin pin
  derivation := none
  categories := categories
  deadline := none
  nonce := some nonce
  route := none

/-- An envelope that answers the request sent as `ro` with `artifact`. -/
def envelope (ro artifact : Octets) : Envelope where
  body :=
    { alg := none, requestDigest := ⟨ro⟩, subject := .fullHistory, derivation := none
      anchor := ⟨pin, none⟩, artifactDigest := ⟨artifact⟩, verification := none
      responder := key, issuedAt := 0 }
  sig := ⟨[]⟩
  artifact := artifact
  verificationContent := none

/-- A mechanism in which the octets `[1]` and `[2]` are requests and only `signed` verifies. -/
def mechanism (q₁ q₂ : Request) (signed : SignedObject → Prop) : Mechanism where
  sha256 := Digest.mk
  parse ro := if ro = [1] then some q₁ else if ro = [2] then some q₂ else none
  sigVerifies _ k m _ := k = key ∧ signed m
  materialVerifies _ := True

/-- A responder that holds `key` and signed exactly `signed`. -/
def responder (signed : SignedObject → Prop) (honors : Categories → Bool) : Responder where
  owns k := k = key
  issued k m := k = key ∧ signed m
  honors := honors

theorem ideal (q₁ q₂ signed honors) :
    Ideal (mechanism q₁ q₂ signed) (responder signed honors) where
  sha256_inj _ _ h := congrArg Digest.octets h
  unforgeable _ _ _ _ _ h := h

/-- `envelope` passes the checks of the request it answers, whatever `categories` that carries. -/
theorem envelope_checked {q₁ q₂ : Request} {signed ro artifact} (categories nonce)
    (h : signed (.envelope (envelope ro artifact).body)) :
    EnvelopeChecked (mechanism q₁ q₂ signed) accepts ro (request categories nonce)
      (envelope ro artifact) where
  check1_freshness _ _ := rfl
  check1_content := rfl
  check2 := rfl
  check3_sig := ⟨rfl, h⟩
  check3_key := rfl
  check4_artifact := rfl
  check4_material := rfl
  check5_subject := rfl
  check5_derivation := rfl
  check5_coverage := rfl
  check6 := trivial

def someCategories : Categories := ⟨"set", ["name"], by decide, by decide⟩

end Witness

open Witness

/--
"Caller Invariance" and "Categories": no envelope member says whether `categories`
was honored. Two requesters hold verifying envelopes with different artifacts for one
subject, derivation and anchor. One carried `categories` and the other did not. The
same keys and the same signed objects belong to a responder that keeps the MUST
and to one that breaks it, and the two differ only in what they honor.
-/
theorem categories_ambiguous :
    ∃ (M : Mechanism) (accepts : KeyId → Prop) (ro₁ ro₂ : Octets) (q₁ q₂ : Request)
      (e₁ e₂ : Envelope) (R R' : Responder),
      M.parse ro₁ = some q₁ ∧ M.parse ro₂ = some q₂ ∧
      EnvelopeChecked M accepts ro₁ q₁ e₁ ∧ EnvelopeChecked M accepts ro₂ q₂ e₂ ∧
      q₁.subject = q₂.subject ∧ q₁.derivation = q₂.derivation ∧
      q₁.categories.isSome ∧ q₂.categories = none ∧
      e₁.body.anchor.digest = e₂.body.anchor.digest ∧ e₁.artifact ≠ e₂.artifact ∧
      (∀ k, accepts k → R.owns k) ∧ R'.owns = R.owns ∧ R'.issued = R.issued ∧
      Ideal M R ∧ Ideal M R' ∧ R.Invariant M ∧ ¬ R'.Invariant M := by
  let e₁ := envelope [1] [10]
  let e₂ := envelope [2] [20]
  let signed (m : SignedObject) : Prop := m = .envelope e₁.body ∨ m = .envelope e₂.body
  let q₁ := request (some someCategories) "a"
  let q₂ := request none "b"
  let M := mechanism q₁ q₂ signed
  have checked₁ : EnvelopeChecked M accepts [1] q₁ e₁ := envelope_checked _ _ (.inl rfl)
  have checked₂ : EnvelopeChecked M accepts [2] q₂ e₂ := envelope_checked _ _ (.inr rfl)
  refine ⟨M, accepts, [1], [2], q₁, q₂, e₁, e₂, responder signed fun _ => true,
    responder signed fun _ => false, rfl, rfl, checked₁, checked₂, rfl, rfl, rfl, rfl, rfl,
    by decide, fun _ h => h, rfl, rfl, ideal .., ideal .., ?_, ?_⟩
  · rintro p₁ p₂ b₁ b₂ ⟨-, ⟨-, s₁⟩, r₁, parsed₁, d₁⟩ ⟨-, ⟨-, s₂⟩, r₂, parsed₂, d₂⟩ question
    have categories := congrArg Question.categories question
    rcases s₁ with s₁ | s₁ <;> rcases s₂ with s₂ | s₂ <;> cases s₁ <;> cases s₂
    · rfl
    · cases d₁; cases d₂; cases parsed₁; cases parsed₂; cases categories
    · cases d₁; cases d₂; cases parsed₁; cases parsed₂; cases categories
    · rfl
  · exact divergence_proves_violation (ideal ..) (fun _ h => h) (fun _ h => h)
      (ro₁ := [1]) (ro₂ := [2]) rfl rfl checked₁ checked₂ rfl (by decide)

/--
"Caller Invariance": a responder that keeps the MUST can serve one requester and
refuse another that asks the same question.
-/
theorem refusal_beside_artifact :
    ∃ (M : Mechanism) (accepts : KeyId → Prop) (ro₁ ro₂ : Octets) (q₁ q₂ : Request)
      (e : Envelope) (r : Refusal) (R : Responder),
      M.parse ro₁ = some q₁ ∧ M.parse ro₂ = some q₂ ∧ ro₁ ≠ ro₂ ∧
      OutcomeChecked M accepts ro₁ q₁ (.artifact e) ∧
      OutcomeChecked M accepts ro₂ q₂ (.refusal r) ∧
      q₁.coverage = q₂.coverage ∧ (∀ anchor, R.question q₁ anchor = R.question q₂ anchor) ∧
      (∀ k, accepts k → R.owns k) ∧ Ideal M R ∧ R.Invariant M := by
  let e := envelope [1] [10]
  let r : Refusal := ⟨⟨none, ⟨[2]⟩, "not_authorized", 0⟩, key, ⟨[]⟩, none⟩
  let signed (m : SignedObject) : Prop := m = .envelope e.body ∨ m = .refusal r.body
  let q₁ := request none "a"
  let q₂ := request none "b"
  refine ⟨mechanism q₁ q₂ signed, accepts, [1], [2], q₁, q₂, e, r, responder signed fun _ => true,
    rfl, rfl, by decide, envelope_checked _ _ (.inl rfl), ⟨rfl, ⟨rfl, .inr rfl⟩, rfl, by decide⟩,
    rfl, fun _ => rfl, fun _ h => h, ideal .., ?_⟩
  rintro _ _ b₁ b₂ ⟨-, ⟨-, s₁⟩, -⟩ ⟨-, ⟨-, s₂⟩, -⟩ -
  rcases s₁ with s₁ | s₁ <;> rcases s₂ with s₂ | s₂ <;> cases s₁ <;> cases s₂
  rfl

/-- info: 'EvidenceRequest.categories_ambiguous' depends on axioms: [propext, Classical.choice] -/
#guard_msgs in
#print axioms categories_ambiguous

/-- info: 'EvidenceRequest.refusal_beside_artifact' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms refusal_beside_artifact

end EvidenceRequest
