- Python CLI: `verify --store` reads a `ledger.db` ledger directory (capsule-emit's
  `docs/ledger-db.md`, format version 1) with the standard library's `sqlite3`, read only.
  A directory that holds `ledger.db` is read from it, not from an older `manifest.json`.
  Signatures are not checked, as for the other ledger forms.
