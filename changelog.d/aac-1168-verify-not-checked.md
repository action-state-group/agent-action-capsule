- `agent-action-capsule verify` states what it did not check. Under each `ok` line it prints
  `not checked: any signature`, and for a ledger `not checked: any signature, or the ledger against its
  checkpoints`; each `--json` result has a `not_checked` list, `signatures` and for a ledger
  `ledger_checkpoints`. Before, a Capsule file with an invalid signature printed `ok: True` with nothing
  said. The checks and the exit codes do not change, and `--transparent`, which checks the issuer's
  signature, prints no such line (#1168).
- The README examples run as written from the published packages, and CI runs them (#1031).
