### Changed (python, breaking): `Capsule.seal()` and the typed blocks refuse a Capsule the draft does not allow

- `Capsule.seal()` runs `verify()` on the Capsule it made and raises `InvariantError` when a check fails, or when the Capsule claims an assurance mode its own bytes do not support (`anchored` before any receipt, for example). Sealing takes about 0.3 ms longer.
- `Capsule.seal()` still seals an `errored` Capsule that states no `effect`, with the `errored_effect_unknown` finding, and now warns (`FutureWarning`): a producer MUST record the `effect`, and a later release will refuse the Capsule. The CrewAI and LangChain listeners of capsule-evidence 0.23.0 to 0.27.0 and capsule-emit 0.4.0 to 0.22.0 write this shape for a failed crew or chain; capsule-evidence 0.28.0 and later record the effect.
- `EffectRecord` takes only the draft's five statuses. `Disposition` refuses a `human_disposed` that is not a boolean, the verdict class `failed`, and an `expiry_policy` on anything but a deferral. `ConstraintRecord` refuses an `id`, `check_type` or `method` that is neither snake_case nor namespaced.

### Fixed (python): `parse_capsule(...).seal()` gives the Capsule's own ID

`parse_capsule` dropped the members it has no field for (`epoch_id`, `decision_id`, a reference's `retention`, a profile's own members, nulls and empty arrays), so sealing again gave another `capsule_id`. It now keeps all of them. A block that holds such members can be taken out of a parsed Capsule, but `seal()` refuses it when it was changed, since the change could lose them. `Capsule` has the new fields `epoch_id`, `decision_id` and `extensions`, and `ReferenceEntry` has `retention`. ([#1219](https://github.com/action-state-group/agent-action-capsule/issues/1219))
