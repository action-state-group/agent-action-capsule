- Interop profile and Go: a request whose `profile` is the empty string names an identifier no
  responder implements, not no profile, so a responder refuses it `request_malformed` under §3.3 step
  4 of `spec/interop-profile-v3.md`. Go `evidencerequest.ParseRequest` accepted it as a request with
  no profile and now refuses it with the detail of any unsupported identifier; `ParseProfileRequest`
  already refused it, and its detail no longer says the request names no profile. The vector
  `request-empty-profile-refused` in `vectors/interop-profile-v3/` covers it (#694).
