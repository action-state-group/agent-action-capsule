- TypeScript: the package root and `/bundle` now load without the optional peer `@action-state-group/cll`
  (agent-action-capsule#856). A plain `npm i` failed with `ERR_MODULE_NOT_FOUND` on the root import
  because four modules imported cll at top level. cll is now loaded on first use. Without it, a
  Bundle with no checkpoint verifies as before, a Bundle with a checkpoint and a well-formed completeness certificate fails closed (interval coverage and per-record membership alike, plain or strict)
  as `completeness_verifier_unavailable` (never a pass, never `completeness_certificate_invalid`), a
  producer-selected membership is withheld as `membership_verifier_unavailable`, and
  `buildEvidenceBundle`, `proofSourceFromCll`, `verifyRetainedHead` and `verifyParentLogWitness`
  throw an error naming `@action-state-group/cll`: a `CllUnavailableError` (new, exported from the root and `/bundle`), except `buildEvidenceBundle`, which keeps its `BundleBuildError`. `check-package.mjs` now imports the packed root
  and `/bundle` with no cll installed.
