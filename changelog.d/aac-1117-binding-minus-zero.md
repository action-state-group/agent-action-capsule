- `vectors/controller-binding-v0/`: a new case, `nostr-created-at-negative-zero`, 66 in all. A
  `created_at` written `-0` is the integer 0, so the Nostr signature over 0 passes.
  ([#1117](https://github.com/action-state-group/agent-action-capsule/issues/1117))
