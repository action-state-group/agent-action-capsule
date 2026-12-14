- TypeScript: a SubtleCrypto digest rejected with `NotSupportedError` or `DataError` is now a
  `ComputationFailedError`, like any other rejected digest. Before, a runtime without the hash
  could read a valid record as invalid, or a matching disclosure as a mismatch (#975).
