# Authoritative conformance vectors

The index of every vector set, with case counts, is [`../VECTORS.md`](../VECTORS.md).

This directory is the language-agnostic, releasable conformance surface for
the Agent Action Capsule repository. Python, Go, and TypeScript consume these
same-commit files in CI.

- `capsule/`: format-4 JCS, Capsule ID, Class-1, store, `references[]`, and
  deliberate unsupported-format rejection cases. Most cases carry
  `spec_version` `-04` and stay frozen: they show format-4 Capsules carrying
  `-04` still verify.
  The `pos-v05-*` cases carry `-05` and exercise the `-05` registrations;
  `python/scripts/generate_v05_vectors.py` regenerates them.
- `producer-envelope/`: binary COSE Producer Envelope cases.
- `disclosure-envelope/`: Disclosure Envelope DE-1 through DE-3 cases.
- `disclosure-policy/`: the plain disclosure policy file, which recipient gets which
  Disclosure Envelope members. Non-normative tooling: no specification owns it.
- `cross-language/`: format-4 inputs used by the all-producer/all-consumer
  interlock: the released `-04` `seal-input.json` and its `-05` twin
  `seal-input-v05.json`, `bundle-producer-log.json`, one checkpointed log
  of signed records every implementation builds the same Evidence Bundles
  from, and `bundle-producer-padded-log.json`, the same for a log whose range
  covers padding leaves (Bundle -02 `non_record_leaves`);
  `python/scripts/generate_bundle_producer_fixture.py` regenerates both.
  `verify-number-findings.json` pins the number findings every verifier
  reports for one record (at most 64 per code, paths cut to 256 characters);
  `python/scripts/generate_verify_number_findings_fixture.py` regenerates it.
  `duplicate-member-names.json` lists JSON texts a reader of Capsules accepts
  or refuses by whether an object holds one member name twice;
  `python/scripts/generate_duplicate_name_fixture.py` regenerates it.
  `cll-ed25519-vectors.json` is a verbatim copy of checkpointed-local-log's
  `checkpoint-conformance-vectors/ed25519-vectors.json`, the strict Ed25519
  cases the witness receipt tests of every
  implementation run.
- `interop/`: established composition and run-under interoperability suites.
- `evidence-request/`: draft-mih-agent-evidence-request-00 to -03 cases
  (request map, subject forms, which record members carry a correlation
  identifier or cite an exchange half, request digest, signed refusal,
  outcomes, caller invariance, retention, the `categories` field, A2A and MCP
  carriage, unavailable-window statements), derived from the draft text;
  `python/scripts/generate_evidence_request_vectors.py` regenerates them.
  `record-payload.json` and `checkpoint-forms.json` are the requester's check of
  a `record_payload/1` answer and the checkpoint forms of
  `spec/interop-profile-v3.md` §6.2.1 and §6.2.3, run in all four languages.
- `record-push-v0/`: carriage vectors for `spec/bindings/record-push-v0.md` §3 and §4 (open
  point RP-1): the `record_push` tool call and the A2A `Message`, strict base64url members, an
  error against an answer, how a sender classifies a reply (an answer Artifact on a task not
  completed is still the answer), and the fixed tool definition and extension entry. Carriage
  only: no record, no stamp proof, no push rule; only the Python reference reader checks them
  yet; `python/scripts/generate_record_push_vectors.py` regenerates them.
- `mcp-evidence-extension-v0/`: experimental vectors for `spec/mcp-evidence-extension-v0.md`:
  Evidence Request octets reused from `interop-profile-v3/` and `interop/composition/mcp-example/`,
  framed over the MCP extension (declaration, exchange, wake, and a Capsule reference citing a wake),
  with must-fail cases for octets altered in transit. Python only;
  `python/scripts/generate_mcp_evidence_extension_vectors.py` regenerates them.
- `settlement/`: draft-mih-agent-settlement-records-01 cases (two-party
  payer/payee leg records, the payment reference join, wrapped objects by
  digest, exact amounts, delivered-content digests, derived states), derived
  from the draft text; `python/scripts/generate_settlement_vectors.py`
  regenerates them.
- `evidence-layer/padding/`: draft-mih-agent-evidence-layer-01 padding
  records ("What a Checkpoint Reveals"): valid records with their
  `capsule_id`, and negatives for a missing or misencoded `store_nonce`, extra
  members, links, payload commitments, `subject_ref`, `principal_ref`, a wrong
  `epistemic_type` and a wrong `capsule_id`;
  `python/scripts/generate_evidence_layer_padding_vectors.py` regenerates them.
- `evidence-layer/retention/`: draft-mih-agent-evidence-layer-01 `UNDISCLOSED`
  retention state ("UNDISCLOSED and policy_uri"): valid headers with a
  `policy_uri`, and negatives for a missing `policy_uri` and for one that is
  not a URI;
  `python/scripts/generate_evidence_layer_retention_vectors.py` regenerates
  them.
- `cll-material/`: `spec/interop-profile-v3.md` §6.2.1 CLL proof encodings: a
  responder's inputs and the exact octets of a `cll-inclusion-proof` and of a
  checkpoint's own consistency proof, including the §10.1 worked example's;
  `python/scripts/generate_cll_material_vectors.py` regenerates them.
- `anchor-witness-v1/`: profile `evidence-interop/3` §6.2.2 witness Receipts
  over an anchor and the `anchor_witnessed` report, positive and MUST-reject;
  `python/scripts/generate_anchor_witness_v1_vectors.py` regenerates them.
- `json-nesting/`: the nesting limit every implementation shares: JSON text
  nested 128 levels deep is read and canonicalized, 129 levels is refused as
  malformed, and a value past the limit has no RFC 8785 form; `spec/interop-profile-v3.md` §5.2
  states the limit (#498);
  `python/scripts/generate_json_nesting_vectors.py` regenerates them.
- `json-encoding/`: the text encoding every implementation shares: a JSON text
  is UTF-8 with no byte order mark; a leading EF BB BF, UTF-16, UTF-32 and
  invalid UTF-8 are refused as malformed, for records, Bundles and Bundle
  fragments (#1043);
  `python/scripts/generate_json_encoding_vectors.py` regenerates them.
- `cbor-nesting/`: the CBOR counterpart: a request nested 128 levels deep (an
  array, a map or a tag around an item is one level) is read by every CBOR
  reader, 129 levels is refused as malformed (#504);
  `python/scripts/generate_cbor_nesting_vectors.py` regenerates them.
- `cbor-request-model/`: a CBOR request is read only in deterministic encoding
  with every item, inside ignored members too, in the request data model; a
  tag, a float, a byte string or any other value outside it is malformed (#529);
  `python/scripts/generate_cbor_request_model_vectors.py` regenerates them.
- `minimum-necessary/`: provisional registry entries held for ratification
  (`spec/REGISTRY.md` §10, §14, §16): SD-JWT (RFC 9901) presentations as a
  revealed `agent_input`, the `disclosure-policy-decisions/v1` and
  `sd-jwt-issuers/v1` Bundle extensions, and the `minimum_necessary_report/1`
  result shape, over one worked example;
  `python/scripts/generate_min_necessary_vectors.py` regenerates them.
- `bundle/strict/`: strict Evidence Bundle verification
  (`verify_bundle(..., strict=True)`): producer signatures, refusing the withdrawn
  `jcs-n` records, the checkpoint read from its signed COSE form,
  producer-selected Bundles, the `disclosures` claim and witness receipts of the
  `cll`, `rekor` and `scrapi` bindings under a supplied witness directory;
  `python/scripts/generate_bundle_strict_vectors.py` regenerates them.
- `bundle/fragment/`: the Evidence Bundle permalink codec ("Fragment Codec" of
  `draft-mih-zhang-agent-disclosure-bundle`): payloads and the tokens an
  independent encoder wrote for them, run by the TypeScript and Go codecs
  (see its README). Hand-maintained; `SHA256SUMS` pins it.
- `bundle/non-record-leaves/`, `bundle/certificate-mode/` and
  `bundle/category-coverage/`: Evidence Bundle -02 under strict verification:
  a range that carries padding leaves in full in
  `completeness_certificate.non_record_leaves`, the producer-selected
  certificate in the shape producers emit, `completeness.selection` values
  naming a mode the verifier does not implement
  (`certificate_mode_unsupported`, never a failure), the certificate's `leaf`
  (Bundle -05: the format of the log's MMR leaves), and the
  `category_coverage` member's five properties;
  `python/scripts/generate_bundle_02_vectors.py` regenerates them.
- `bundle/parent-log-witness/`: Evidence Bundle -03's `parent-log-witness/v1`
  extension under strict verification: a checkpoint witnessed through a parent
  log, whole or up to an earlier checkpoint, the extent the verifier computes,
  parent and Bundle logs in different leaf formats (`parent.leaf`, Bundle -05),
  and one failing case per broken link;
  `python/scripts/generate_bundle_parent_witness_vectors.py` regenerates them.
- `checkpoint-consistency/`: `verifyRetainedHead` (checkpoint consistency): whether a
  log's current head extends a head the reader kept, with a consistency proof; passing,
  `not_present` and failing cases;
  `python/scripts/generate_checkpoint_consistency_vectors.py` regenerates them.
- `bundle/composed-controller-binding/`: the `controller_binding` join basis
  of Evidence Bundle -02's `composed/v1`: a linked join (redundant, never
  corroborating), unjoined joins (revoked, one key signing for both, other
  keys, outside the window), a declared state a revocation contradicts, and
  joins that cannot be derived (no binding record delivered, a method or key
  type not implemented), and joins with an empty-history member (linked:
  `one_sided`; revoked: `unjoined`; no checkpoint: not derivable);
  `python/scripts/generate_bundle_composed_cb_vectors.py` regenerates them.
- `bundle/composed-key-source/`: Evidence Bundle -03 member keys under
  `controller_binding` and `same_key`: a key read from a root record's verified
  signature, or for an unsigned root record from its log's checkpoint when the
  record's identity and own membership hold (at the checkpoint's time); the
  forged and broken cases that give no key; the optional `pointer`; and a log
  in the other leaf format (Bundle -05);
  `python/scripts/generate_bundle_composed_key_source_vectors.py` regenerates them.
- `bundle/composed-history/`: History members and the `same_key` join basis of
  Evidence Bundle -03's `composed/v1`: two parties' halves of one exchange
  joined on its identifier, each party's History tied to its own half by
  `same_key` (redundant, never corroborating), a History anchored before the
  exchange (still `agree`, times reported as facts), a key mismatch, root
  records whose key is not their verified signer, failed and unverified
  History members, refused and empty-history halves, two Histories under
  `controller_binding`, and malformed blocks;
  `python/scripts/generate_bundle_composed_history_vectors.py` regenerates them.
- `interop-profile-v3/` and `interop-profile-v3-requirement-facts/`: conformance cases for
  `spec/interop-profile-v3.md` (`evidence-interop/3`): the exchange, a carried foreign object, the
  refusals and their signed `policy_digest`, the acceptance record, lifecycle links and carriage over
  A2A, MCP and HTTP, each pinning its trust policy, verification policy, contract version and
  evaluation time; `python/scripts/generate_interop_profile_vectors.py` regenerates them. The sets of
  the superseded v0, v1 and v2 are removed; the set's README maps the v2 cases.
- `evidence-contract-obligation/`: the one obligation shape of
  `spec/interop-profile-v3.md` §11.3.2 (P-76): a native obligation requirement
  accepted, the same obligation in the dropped abstract shape refused, and an
  abstract outcome requirement still accepted. Hand-written;
  `schemas/check_evidence_contract_examples.py` runs it.
- `coverage-declaration-v0/`: the coverage declaration of `spec/interop-profile-v3.md` §6.7: one
  positive per coverage kind, the cherry-picked and record-missing negatives, an aggregate
  declaring more than its evidence, two source negatives, and two pairs of agreeing halves for
  issuer independence. Built from the personal-history run;
  `python/scripts/generate_coverage_declaration_v0_vectors.py` regenerates them.
- `controller-binding-v0/`: the controller binding record of `spec/controller-binding-v0.md` and
  its use in issuer independence (`spec/interop-profile-v3.md` §6.7.4): one valid binding per claim
  type, and expired, revoked, one-key-signed, same-key, other-keys, no-half-key-bound, forged-credential,
  unknown-method, unbound-delegator and revocation cases, each over a pair of agreeing halves;
  `python/scripts/generate_controller_binding_v0_vectors.py` regenerates them.
- `person-signature-v0/`: the person signature of `spec/person-signature-v0.md`, a person's own
  WebAuthn assertion over a signed record's digest, carried beside the record: valid ES256 and
  Ed25519 assertions, correctly signed policy negatives (type, challenge, origin, cross-origin,
  relying party, user presence and verification, a key that is not the person's, the record
  signer's key), bad and raw r||s signatures, unknown key types and algorithms, malformed objects,
  absent signatures, and several signatures for one record;
  `python/scripts/generate_person_signature_v0_vectors.py` regenerates them.
- `adapters/x402/`: the x402 adapter declaration `spec/adapters/x402-v0.md`: a positive and a
  native-check-fails case for an `exact`/`eip3009` payment, with the wrapped objects' octets, the
  relying party's policy and recorded lookup, and the expected `native_check` reports. Constructed,
  not recorded, and signed with a published development key;
  `python/scripts/generate_adapter_x402_vectors.py` regenerates them.

- `result-root/`: the Result-root gate, which verified member of a bundle's
  root carries the Evidence Result v0 it is rooted on (the two carriers and
  the one-headline-document rule of `ts/docs/result-root.md`): sealed
  bundles, each with what `CarriesResult` and `RootOf` decide.
  Reference-derived, not a conformance requirement of any profile: Go
  `go/evidenceresult` and the TypeScript gate run them, and
  `ts/test/result-root-go-parity.test.ts` generates them.
- `adapters/ucp/`: the UCP adapter cases of `spec/adapters/ucp-v0.md` §3, a
  checkout carrying `ap2.merchant_authorization`: a positive and a
  native-check-fails case, signed with the RFC 7515 Appendix A.3 example key;
  `python/scripts/generate_ucp_adapter_vectors.py` regenerates them.
- `adapters/erc-8183/`: the ERC-8183 adapter profile `spec/adapters/erc-8183-v0.md`: jobs whose
  evaluator's `reason` is the Capsule ID of a sealed `evaluation-report/v1`, with the job's recorded
  lookups, the report capsule, its Producer Envelope and payload, and the expected status of each
  of the profile's seven checks. Five passing jobs (`met`/`complete`, `not_met`/`reject` and the
  `not_evaluable` and `out_of_scope` refunds) and twenty MUST-reject ones. Constructed, no chain read, signed with
  test keys derived from public labels; `python/scripts/generate_adapter_erc8183_vectors.py`
  regenerates them.
- `adapters/nostr-mailbox/`: EXPERIMENTAL, not conformance vectors for any profile. The Nostr
  mailbox carriage of `spec/bindings/nostr-mailbox-v0.md`: request and reply events around the
  `interop-profile-v3` envelopes and refusal, with a positive exchange, a refusal, a redelivery,
  wrong-key and replayed envelopes, replies accepted by their content and a limit on them, events
  that are not replies, and absences at a deadline and at a local timeout;
  `python/scripts/generate_nostr_mailbox_vectors.py` regenerates them.
- `adapters/evidence-commitment-carriers/`: EXPERIMENTAL, not conformance vectors for any profile.
  The carriers of `spec/bindings/evidence-commitment-carriers-v0.md`: one signed evidence
  commitment through a directory attestation entry, an A2A extension entry, a Nostr announce
  event and an ERC-8004 registration file's service entry, with a forged entry, a forged key id, a bad staple, a stale digest, a key mismatch, an
  older commitment beside a newer one, a tie, a future-dated commitment, the cards handed to
  the admission pack, carrier entries that are not read, and ERC-8004 registration files whose
  `registrations[]` do not match the agent;
  `python/scripts/generate_evidence_commitment_carriers_vectors.py` regenerates them.

Reference-derived corpora and checksum manifests can be regenerated with:

```bash
python3 python/scripts/generate_all_vectors.py
```

The top-level `SHA256SUMS` lists every file under this directory except the
checksum files themselves. A corpus with its own `SHA256SUMS` lists its files
there as well; `judge/`, `profiles/` and `cross-language/` rely on the
top-level list alone.
The release workflow checks the top-level list before it archives the
directory, so a file it does not list would ship unverified.

A full run must leave this directory unchanged;
`.github/workflows/vectors.yml` enforces it, so a generator that drops or
rewrites a case fails CI. Generators run in manifest order: a base generator
writes its corpus manifest and later ones, including the append-only
`generate_parity_hardening_vectors.py` and
`generate_envelope_encoding_vectors.py`, append their cases.

The `-04` capsule cases are a deliberate compatibility set, kept `-04`
because a verifier must accept `-04` and `spec_version` is in the Capsule ID
preimage; new cases default to `-05`. The four legacy-format negatives
(`neg-format-version-unknown`, `neg-v2-canonicalization-absent`,
`neg-v2-canonicalization-null`, `neg-v3-format-version-unsupported`) are
frozen fixtures: the reference refuses to seal formats 1, 2 and 3, so the
generators list them without rewriting them.

`spec-derived` cases stay the implementation-independent authority: their
recorded preimages and expected results come from the draft and RFC 8785. The
generators reproduce them only to show the reference agrees. If a generator's
output differs from one, fix the generator or the reference, never the case.

The `vectors/vX.Y.Z` release workflow archives this directory directly. The
release asset is a deterministic snapshot at the selected commit; consumers
must pin the printed SHA-256 digest.

Moved sets: `personal-history-basic-v0/` now lives at the company home (evidencebook
`testdata/personal-history-basic-v0/`). The superseded `spec/interop-profile-v0.md` §6.7.6 and
`spec/interop-profile-v1.md` §6.7.6 still name it as the coverage declaration set's generation input;
read that as history: the set is generated from its own `coverage-declaration-v0/responder-run.json`.
`scripts/check_moved_to_company.py` keeps the moved sets out of this directory.

## Provenance

Each case may carry a `provenance` field in both its `vectors.json` entry and
its `expected.json`. `reference-derived` identifies an expected result frozen
from the reference verifier. `spec-derived` identifies a value derived from the
draft and RFC 8785 without running any repository implementation. A
`spec-derived` expected result records each literal RFC 8785 canonical string
used for a SHA-256 golden value in `canonical_preimages`.
