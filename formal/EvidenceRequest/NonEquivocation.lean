-- SPDX-License-Identifier: BSD-3-Clause
import EvidenceRequest.Model

/-! "Caller Invariance": two verifying answers to one question under one anchor agree. -/

namespace EvidenceRequest

variable {M : Mechanism} {R : Responder} {accepts₁ accepts₂ : KeyId → Prop}
  {ro₁ ro₂ : Octets} {q₁ q₂ : Request}

/-- The function form of the MUST implies the relational one. -/
theorem deterministic_invariant {f : Question → Octets} (h : R.Deterministic M f) :
    R.Invariant M := by
  intro q₁ q₂ b₁ b₂ h₁ h₂ hq
  rw [h q₁ b₁ h₁, h q₂ b₂ h₂, hq]

/-- An envelope that passes the checks is an answer the responder signed. -/
theorem EnvelopeChecked.answered {accepts : KeyId → Prop} {ro : Octets} {q : Request}
    {e : Envelope} (ideal : Ideal M R) (keys : ∀ k, accepts k → R.owns k)
    (parsed : M.parse ro = some q) (h : EnvelopeChecked M accepts ro q e) :
    R.Answered M q e.body where
  owns := keys _ h.check3_key
  issued := ideal.unforgeable _ _ _ _ (keys _ h.check3_key) h.check3_sig
  request := ⟨ro, parsed, h.check2.symm⟩

/-- The ways two outcomes can stand side by side: the same bytes, or one is no artifact. -/
inductive Agree : Outcome → Outcome → Prop where
  | sameBytes {e₁ e₂} : e₁.artifact = e₂.artifact → Agree (.artifact e₁) (.artifact e₂)
  | refusedLeft {r o} : r.body.reason ∈ registeredReasons → Agree (.refusal r) o
  | refusedRight {o r} : r.body.reason ∈ registeredReasons → Agree o (.refusal r)
  | absentLeft {a o} : Agree (.absence a) o
  | absentRight {o a} : Agree o (.absence a)

/--
Two requesters that ask one responder the same question, and whose artifacts name
the same anchor, hold identical artifact bytes, or one of them holds a refusal with a
registered reason or its own record of an absence.
-/
theorem non_equivocation {o₁ o₂ : Outcome}
    (ideal : Ideal M R) (invariant : R.Invariant M)
    (keys₁ : ∀ k, accepts₁ k → R.owns k) (keys₂ : ∀ k, accepts₂ k → R.owns k)
    (parsed₁ : M.parse ro₁ = some q₁) (parsed₂ : M.parse ro₂ = some q₂)
    (checked₁ : OutcomeChecked M accepts₁ ro₁ q₁ o₁)
    (checked₂ : OutcomeChecked M accepts₂ ro₂ q₂ o₂)
    (subject : q₁.subject = q₂.subject) (derivation : q₁.derivation = q₂.derivation)
    (categories : q₁.categories.filter R.honors = q₂.categories.filter R.honors)
    (anchor : ∀ e₁ e₂, o₁ = .artifact e₁ → o₂ = .artifact e₂ →
      e₁.body.anchor.digest = e₂.body.anchor.digest) :
    Agree o₁ o₂ := by
  cases o₁ with
  | refusal r => exact .refusedLeft checked₁.check4
  | absence a => exact .absentLeft
  | artifact e₁ =>
    cases o₂ with
    | refusal r => exact .refusedRight checked₂.check4
    | absence a => exact .absentRight
    | artifact e₂ =>
      refine .sameBytes (ideal.sha256_inj _ _ ?_)
      rw [← checked₁.check4_artifact, ← checked₂.check4_artifact]
      refine invariant _ _ _ _ (checked₁.answered ideal keys₁ parsed₁)
        (checked₂.answered ideal keys₂ parsed₂) ?_
      simp only [Responder.question, subject, derivation, categories, anchor e₁ e₂ rfl rfl]

/-- Under one `expected_pin` the anchors are equal by check 5, so nothing is assumed of them. -/
theorem non_equivocation_pinned {o₁ o₂ : Outcome} {pin : Digest}
    (ideal : Ideal M R) (invariant : R.Invariant M)
    (keys₁ : ∀ k, accepts₁ k → R.owns k) (keys₂ : ∀ k, accepts₂ k → R.owns k)
    (parsed₁ : M.parse ro₁ = some q₁) (parsed₂ : M.parse ro₂ = some q₂)
    (checked₁ : OutcomeChecked M accepts₁ ro₁ q₁ o₁)
    (checked₂ : OutcomeChecked M accepts₂ ro₂ q₂ o₂)
    (subject : q₁.subject = q₂.subject) (derivation : q₁.derivation = q₂.derivation)
    (categories : q₁.categories.filter R.honors = q₂.categories.filter R.honors)
    (pinned₁ : q₁.coverage = .expectedPin pin) (pinned₂ : q₂.coverage = .expectedPin pin) :
    Agree o₁ o₂ := by
  refine non_equivocation ideal invariant keys₁ keys₂ parsed₁ parsed₂ checked₁ checked₂
    subject derivation categories ?_
  rintro e₁ e₂ rfl rfl
  have h₁ := checked₁.check5_coverage
  have h₂ := checked₂.check5_coverage
  rw [pinned₁] at h₁
  rw [pinned₂] at h₂
  exact h₁.trans h₂.symm

/--
Two verifying envelopes with different artifacts for one question under one anchor
prove that the responder broke the MUST. Nothing is assumed of its conduct.
-/
theorem divergence_proves_violation {e₁ e₂ : Envelope}
    (ideal : Ideal M R)
    (keys₁ : ∀ k, accepts₁ k → R.owns k) (keys₂ : ∀ k, accepts₂ k → R.owns k)
    (parsed₁ : M.parse ro₁ = some q₁) (parsed₂ : M.parse ro₂ = some q₂)
    (checked₁ : EnvelopeChecked M accepts₁ ro₁ q₁ e₁)
    (checked₂ : EnvelopeChecked M accepts₂ ro₂ q₂ e₂)
    (question : R.question q₁ e₁.body.anchor.digest = R.question q₂ e₂.body.anchor.digest)
    (differ : e₁.artifact ≠ e₂.artifact) :
    ¬ R.Invariant M := by
  intro invariant
  refine differ (ideal.sha256_inj _ _ ?_)
  rw [← checked₁.check4_artifact, ← checked₂.check4_artifact]
  exact invariant _ _ _ _ (checked₁.answered ideal keys₁ parsed₁)
    (checked₂.answered ideal keys₂ parsed₂) question

/--
When both requests carry the same `categories` value, or both carry none, the two
requesters can decide this without knowing which categories the responder honors.
-/
theorem same_categories_decides {e₁ e₂ : Envelope}
    (ideal : Ideal M R)
    (keys₁ : ∀ k, accepts₁ k → R.owns k) (keys₂ : ∀ k, accepts₂ k → R.owns k)
    (parsed₁ : M.parse ro₁ = some q₁) (parsed₂ : M.parse ro₂ = some q₂)
    (checked₁ : EnvelopeChecked M accepts₁ ro₁ q₁ e₁)
    (checked₂ : EnvelopeChecked M accepts₂ ro₂ q₂ e₂)
    (subject : q₁.subject = q₂.subject) (derivation : q₁.derivation = q₂.derivation)
    (categories : q₁.categories = q₂.categories)
    (anchor : e₁.body.anchor.digest = e₂.body.anchor.digest)
    (differ : e₁.artifact ≠ e₂.artifact) :
    ¬ R.Invariant M :=
  divergence_proves_violation ideal keys₁ keys₂ parsed₁ parsed₂ checked₁ checked₂
    (by simp only [Responder.question, subject, derivation, categories, anchor]) differ

/-- info: 'EvidenceRequest.deterministic_invariant' does not depend on any axioms -/
#guard_msgs in
#print axioms deterministic_invariant

/-- info: 'EvidenceRequest.non_equivocation' depends on axioms: [propext, Classical.choice] -/
#guard_msgs in
#print axioms non_equivocation

/-- info: 'EvidenceRequest.non_equivocation_pinned' depends on axioms: [propext, Classical.choice] -/
#guard_msgs in
#print axioms non_equivocation_pinned

/-- info: 'EvidenceRequest.divergence_proves_violation' depends on axioms: [propext, Classical.choice] -/
#guard_msgs in
#print axioms divergence_proves_violation

/-- info: 'EvidenceRequest.same_categories_decides' depends on axioms: [propext, Classical.choice] -/
#guard_msgs in
#print axioms same_categories_decides

end EvidenceRequest
