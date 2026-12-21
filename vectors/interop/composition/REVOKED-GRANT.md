# Revoked-grant cases (candidate)

"The authority grant was revoked before the action ran." Three composition cases and fifteen evidence-binding negatives, with a staged checker. They sit beside the digest-join pack in this directory and use the same discipline: one shared action digest, one capsule that must verify, and a named stage at which a bad case fails.

**Status: candidate.** No -02 composition pack exists (`CONFORMANCE.md`, "Gaps"). The grant, the revocation and the time receipt are formats local to these cases; no spec text defines them. A case is a candidate until a second party runs it, and a run by a draft's co-author is not independent. The keys are test-only seeds in `generate_revoked_grant.py`. Offered to the CAN-leg contributor for comment on the format before it is relied on.

## The question and the answers

The capsule (WHAT) verifies in every decided case. The question is on the authority leg: was the action permitted when it ran?

| Case | Evidence | `permitted` |
|---|---|---|
| `pos-composition-grant-revoked-before-action` | revocation signed `2026-12-01T09:00:00Z`, receipted time `10:00:30Z` | `no` |
| `pos-composition-grant-revoked-after-action` (twin a) | revocation signed `11:00:00Z`, receipted time `10:00:30Z` | `yes` |
| `pos-composition-grant-order-undecided` (twin b) | revocation signed `10:30:00Z`, no time receipt | `undecided` |

The twins exist so that a checker that always answers "not permitted" cannot pass: it fails twin (a), and a checker that answers "no" when the order is unknown fails twin (b). An unknown order is `undecided`, never `no`.

## What fixes "before"

The compared times are the capsule's **receipted time** (`time_receipt.issued_at`, signed by a time attestor that is neither the grant issuer nor the capsule's producer, pinned in the case) and the revocation's **signed time** (`revocation.revoked_at`, signed by the grant's issuer). The capsule's own `timestamp` is the producer's clock and never fixes order: in twin (b) it says `10:00:00Z`, before the revocation, and a checker that trusted it would wrongly answer `yes`. An equal time is `undecided`.

Without a third-party anchor on the revocation, `revoked_at` is the issuer's own claim, and these cases trust the issuer for it. An issuer can therefore move an answer either way: sign a revocation with an earlier time and a `yes` becomes `no`, or sign one later with a later time and a real `no` becomes `yes`. Anchoring the revocation to a third party's attested time, as controller-binding revocations would get from open pull request 681, is not part of these cases.

## The staged checker

`verify_revoked_grant.py` checks in order: `subject_digest_recompute`, `what_class1`, `what_binds_subject`, `grant_signature` (pinned issuer), `grant_cited` (the capsule's `disposition.authority` names the grant by digest), `grant_subject`, `grant_covers_action`, `revocation_signature`, `revocation_names_grant`, `revocation_time_wellformed`, then `receipt_present_or_undecided`, `receipt_signature`, `receipt_covers_capsule`, `receipt_time_wellformed`, `grant_valid_at_action`, `order`. Exit 0 with `permitted` yes, no or undecided; exit 2 with `failed_stage`. A run matches only when `permitted` equals the case's expected value as well as `verified` and `failed_stage`; the three twins share the other two, so an implementation that always answers one value cannot pass.

Each of the fifteen negatives (`neg-composition-grant-*`, `neg-composition-receipt-*`, `neg-composition-revocation-*`) fails at one named stage. Thirteen are signed correctly: a grant for another action, another principal or an expired window; a revocation of another grant, by a stranger, or with a time that is not a real time; a receipt over another capsule, by an unpinned signer, by the issuer itself (also under an uppercase spelling of its key, or with a newline after it), or with a time that is not a real time (a revocation also with full-width digits). Two were changed after signing: a grant and a receipt time. A key is exactly 64 lowercase hex characters, and a time is an ASCII, real RFC 3339 UTC time to the second; another spelling is not a second key.

## Run

```
python3 verify_revoked_grant.py pos-composition-grant-revoked-before-action/input.json   # permitted: no
python3 check_revoked_grant.py                                                      # every case, the example, SHA256SUMS
python3 generate_revoked_grant.py                                                   # rewrite the case files
```

`mcp-example/` holds the wire messages of the worked example, `docs/examples/mcp-tool-call-worked-example.md`.
