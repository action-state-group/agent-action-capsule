- spec(verification-display): section 6.2 makes the verification banner the page's one trust
  statement. A `valid` verdict is drawn as verified only when an outside witness has vouched
  for the whole log; with no witness receipt, a receipt this page cannot check, or a parent-log
  witness that covers only some entries, the banner is `incomplete` (with `data-verdict`
  `valid`) and names the missing witness in words. On a Result page the order is now the
  header chrome, the answer, the banner, then the strip. `ts/src/verification-page.ts`
  (`verificationBanner`, `witnessStanding`) and `vectors/viewer-core-text/` (25 entries, three
  new banner states) follow.
  Readers of `data-verdict`: `valid` no longer implies `data-verify="verified"`; an unwitnessed
  page is `data-verify="incomplete"` with `data-verdict="valid"`.
