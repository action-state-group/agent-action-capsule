- Go `evidenceresult.Error` has `Claims`, one entry for each of `Findings`: the index in the document of
  the claim the finding is about, or -1 for a finding about no single claim. A caller can name the claim
  at fault without showing text the document chose. `Error()` and `Findings` do not change (#1091).
- Go `witness.VerifyCOSEReceipt` still refuses an ML-DSA receipt, and its error now names the function
  that verifies one, `VerifyCOSEReceiptUnder` (#813).
