- **Breaking.** TypeScript `buildResultRoot` fails two more kinds of close claim, on `close_state`, that it counted under their
  stated verdict before: a `CONTESTED` one stated `met`, and an `AGREED` or `CONTESTED` one without its `peer` or
  `peer_close_ref`. A claim whose `type` the library does not know but which carries a `reconcile` or `close` body is
  judged by that body; its row stays unrecognized. The Go, Rust and Python gates already refuse all three
  ([#1181](https://github.com/action-state-group/agent-action-capsule/issues/1181)).
