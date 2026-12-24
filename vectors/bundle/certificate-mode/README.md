# Evidence Bundle vectors: certificate modes

These vectors pin strict `verify_bundle` on the certificate mode a Bundle
names in `completeness.selection` (`draft-mih-zhang-agent-disclosure-bundle-02`,
"Certificate Modes") and on the leaf format its certificate names in `leaf`
(`draft-mih-zhang-agent-disclosure-bundle-05`, "The leaf of an entry").
Everything not described here is read exactly as in
`../strict/README.md`: the case format, the claims and their order, the
verdict, and how to consume a case.

The log is the 64-leaf padded log of `../non-record-leaves/`.

## The rules

- **`selection` absent** (the member is not there; a present `null` is a
  value): **a range certificate.** The -01 rules apply, and
  `../non-record-leaves/` for a range that covers padding.
- **`selection` is `producer-selected`.** The producer chose the records; the
  certificate has no range (`first_seq`, `last_seq`, `body_digests`,
  `range_proof`) and claims nothing about the records between them. Interval
  coverage is `withheld` (`selection_not_checkable`). Per-record membership is
  each record's inclusion proof against the checkpoint, as in `../strict/`
  ("Producer-selected Bundles"), and in addition the certificate's `log_id`
  must equal the checkpoint's (`completeness_certificate_invalid`). With no
  signed checkpoint, the proofs are checked against the Bundle's JSON
  `checkpoint` (`range_root` must equal its `root`; the proof `size` its
  `mmr_size`): a failure stays a failure, and a claim that did not fail is
  `withheld` with `checkpoint_unverified`, as for a range Bundle.
  `payloads_mode` `none` says the Bundle carries no payload material; it
  changes no check.
- **Any other `selection` value**, including one that is not a string, names a
  mode the verifier does not implement. Interval coverage and per-record
  membership are both `withheld` with the one finding
  `certificate_mode_unsupported`, so the verdict is at best `INCOMPLETE`. The
  certificate is not read under any other mode, even when it would verify as a
  range, and the verifier never fails the Bundle for the mode.
- **`completeness_certificate.leaf`** names the format of every MMR leaf of the
  log. `mmr-profile-01` is SHA-256(0x00 || `pos` || SHA-256("") || E), with
  `pos` one more than the leaf's MMR node index, as 8 octets, big-endian;
  `cll-02`, and an absent member, is SHA-256(0x00 || E). The verifier computes
  that one format and never tries the other, so a certificate that names the
  wrong one fails as any wrong proof does. Any other value, `null` included,
  fails interval coverage and per-record membership with the one finding
  `leaf_format_invalid`; a producer-selected Bundle's interval coverage stays
  `withheld`, and so does its per-record membership when its checkpoint fails.

## Cases

| id | What it shows | verdict |
|---|---|---|
| `incomplete-producer-selected-padded-log` | the 8 records of the padded log, producer-selected, `payloads_mode` `none` | INCOMPLETE |
| `neg-producer-selected-padded-log-tampered` | the same with the root record's proof edited | INVALID |
| `incomplete-certificate-mode-unknown` | `selection` `x-sampled` | INCOMPLETE |
| `incomplete-certificate-mode-not-a-string` | `selection` `7` | INCOMPLETE |
| `incomplete-certificate-mode-unknown-on-range` | a valid range [33, 64] under `selection` `x-sampled` | INCOMPLETE |
| `incomplete-certificate-mode-null` | the valid range [33, 64] under `selection` `null` | INCOMPLETE |
| `neg-producer-selected-unsigned-checkpoint-tampered` | the tampered Bundle without `checkpoint.cose` | INVALID |
| `neg-producer-selected-certificate-log-id` | the certificate names another log | INVALID |
| `neg-producer-selected-certificate-log-id-non-record-leaves` | the same, with `non_record_leaves` carried: per-record membership fails | INVALID |
| `pos-leaf-mmr-profile-01-whole-log` | the whole log with `mmr-profile-01` leaves, named | VALID |
| `pos-leaf-mmr-profile-01-range` | the range [33, 64] of that log | VALID |
| `pos-leaf-cll-02-named` | the range [33, 64] of the `cll-02` log, naming `cll-02` | VALID |
| `incomplete-leaf-mmr-profile-01-producer-selected` | the 8 records of the `mmr-profile-01` log, producer-selected | INCOMPLETE |
| `neg-leaf-removed` | the `mmr-profile-01` range without `leaf` | INVALID |
| `neg-leaf-names-cll-02` | the `mmr-profile-01` range naming `cll-02` | INVALID |
| `neg-leaf-names-mmr-profile-01` | the `cll-02` range naming `mmr-profile-01` | INVALID |
| `neg-leaf-removed-producer-selected` | the producer-selected `mmr-profile-01` Bundle without `leaf` | INVALID |
| `neg-leaf-names-mmr-profile-01-producer-selected` | the producer-selected `cll-02` Bundle naming `mmr-profile-01` | INVALID |
| `neg-leaf-null` | the `cll-02` range with `leaf` `null` | INVALID |
| `neg-leaf-unknown` | the `mmr-profile-01` range with `leaf` `mmr-profile-02` | INVALID |
| `neg-leaf-case` | the `mmr-profile-01` range with `leaf` `MMR-PROFILE-01` | INVALID |
| `neg-leaf-not-a-string` | the `mmr-profile-01` range with `leaf` an array | INVALID |
| `neg-leaf-null-producer-selected` | the producer-selected `cll-02` Bundle with `leaf` `null` | INVALID |
| `neg-leaf-null-producer-selected-certificate-log-id` | the same, the certificate naming another log: per-record membership is `withheld` (`checkpoint_unverified`) | INVALID |

## Regenerating

`python3 python/scripts/generate_bundle_02_vectors.py` (see
`../non-record-leaves/README.md`).
