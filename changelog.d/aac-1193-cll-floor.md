### Changed

- Python: the `bundle` extra now needs `checkpointed-local-log>=0.12.0`
  (was `>=0.9.0`). The verifier asks it why a checkpoint did not verify, which
  earlier releases cannot say: with 0.11.0, 36 of the strict-vector and
  checkpoint cases fail, and with 0.9.0 or 0.10.0 the checkpoint cases do not
  run.
