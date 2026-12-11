### Changed

- **Breaking**, check 6 (Python, Go, TypeScript): an object in the store counts
  as a chain parent only when its content matches the `capsule_id` it carries.
  One that does not (altered after sealing, or an id with nothing behind it) is
  the new error `chain_parent_invalid`, so a child that verified before can now
  fail. A parent that matches its id but fails another check still counts. A
  bare id string in the store is accepted as asserted by the caller
  ([#338](https://github.com/action-state-group/agent-action-capsule/issues/338)).
- **Breaking**, Go `inferencehistory`: `artifact_form`, `units`, `labels`,
  `period_alignment` and `period_floor` now cover `verdict_counts`, so Go can
  now fail files it used to pass
  ([#723](https://github.com/action-state-group/agent-action-capsule/issues/723)).
- **Verdict change**, Evidence Bundle strict verification (Python, Go,
  TypeScript; a caller gating on `INVALID` no longer stops these): a well-formed
  empty-history Bundle is `INCOMPLETE`, not `INVALID`; its record, signature,
  coverage and membership claims read `withheld` `no_records`, and the
  TypeScript page says there is no history, with the signed checkpoint time when
  the checkpoint verifies
  ([#925](https://github.com/action-state-group/agent-action-capsule/issues/925)).
- **Verdict change**, Evidence Bundle page (Go, TypeScript): a refused Bundle no longer lists
  per-record membership as failed when its proofs hold. A TypeScript runtime
  with no Ed25519 reads a record bound to no log position as incomplete, not
  failed, where it read failed before
  ([#917](https://github.com/action-state-group/agent-action-capsule/issues/917)).
- TypeScript: the new `bundleProducerKeys` returns the declared producer key and
  every Ed25519 key whose signature verifies on a record of the Bundle; classify
  countersignatures with it, so such a key never reads as independent, with or
  without `producer-key/v1`. Nothing changes for a caller until it uses this
  function (capsule-viewer:
  [capsule-viewer#1418](https://github.com/action-state-group/capsule-viewer/issues/1418))
  ([#791](https://github.com/action-state-group/agent-action-capsule/issues/791)).
- TypeScript result root: a calibration claim whose cited records break
  Evidence Result v0 section 4.1 fails (`failedOn: "calibration"`)
  ([#747](https://github.com/action-state-group/agent-action-capsule/issues/747)).

### Fixed

- Per-record membership findings are the same on every run and in every
  language when two records claim one `seq`: records order, then membership ids
  that name no record
  ([#399](https://github.com/action-state-group/agent-action-capsule/issues/399)).
- Go `evidenceresult.RootOf` and the TypeScript Result-root gate read an absent
  `disclosures` member as empty
  ([#788](https://github.com/action-state-group/agent-action-capsule/issues/788)).
- TypeScript `buildDisclosureEnvelope` returns copies of the Capsule and the
  preimages it checked, so a caller changing them during the check cannot change
  the envelope
  ([#795](https://github.com/action-state-group/agent-action-capsule/issues/795)).
- TypeScript outcome report: a plain cited Capsule's own disclosed conversation
  is shown
  ([#780](https://github.com/action-state-group/agent-action-capsule/issues/780)),
  and a conversation is dated by the first of its claims that states a day
  ([#775](https://github.com/action-state-group/agent-action-capsule/issues/775)).
