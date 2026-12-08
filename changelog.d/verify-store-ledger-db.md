- Python CLI: `verify --store` reads a directory holding `ledger.db` through a ledger loader, a
  callable registered under the entry point group `agent_action_capsule.ledger_loaders` by the
  package that writes the ledger (contract in `docs/ledger-grade.md`). Such a directory is never
  read from an older `manifest.json`. Signatures are not checked, as for the other ledger forms. Records a loader gives as
  `unsigned_capsule` or `entry` are counted apart, never as verified evidence; their results say `checks_ok`, not `ok`.
