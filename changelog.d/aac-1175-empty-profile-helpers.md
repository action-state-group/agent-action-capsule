- Go `evidencerequest`: `Refusal.VerifyForAsked` and `CheckRefusalAsked` take the asked profile as a
  `*string`, nil for a request that named none, so a caller can check the refusal of a request whose
  `profile` is the empty string, an identifier no responder implements (`evidence-interop/3` §3.3
  step 4 and §6.3). The functions that take a string still read `""` as no profile (#1175).
