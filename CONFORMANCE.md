# Conformance

What an implementation has to match before it can say it conforms to one of the
Internet-Drafts in this family: which draft, which vector sets, which fields.

The drafts are the authority. This file applies them to the published vectors
and adds no requirement. Where it and a draft disagree, the draft wins and this
file is wrong. [`VECTORS.md`](VECTORS.md) lists every vector set in this
repository, including those that belong to none of these drafts.

## The rule

An implementation conforms to a draft when, on every case of that draft's
vector sets, it matches what the draft makes normative:

1. the **identifiers and digests**;
2. the **verdict**;
3. the **numbered checks or registered codes that fail**.

Severities, informational findings and messages are diagnostic. Report them if
you like; a difference in them is not a failure.

Four consequences:

- **A code counts only if the draft defines it.** Many sets also pin the codes
  this repository's verifiers print. Where the draft does not name a code, match
  the verdict and treat the code as diagnostic. The table says which is which.
- **Each draft is claimed separately.** Conforming to the capsule draft says
  nothing about Evidence Request, and the reverse.
- **A case can depend on a later revision than the one claimed.** Report it on its
  own line, with the requirement it depends on. It does not count against the
  claim.
- **A claim names a role, a draft revision and a vector commit.** "Verifier,
  `draft-mih-scitt-agent-action-capsule-06`, vectors at `<commit>`" is a claim.
  "AAC conformant" is not.

Vectors test only what they contain. A full match is evidence about those cases,
not a certification, and does not replace reading the draft.

### Classes in the capsule draft

The capsule draft defines its own classes, and this file does not change them
([-07, "Conformance: two verifier classes and one producer class"](spec/draft-mih-scitt-agent-action-capsule-07.md)):

- **Class 1** verifiers do structural and integrity checks, with no manifest.
- **Class 2** (manifest-aware) verifiers also apply an Action Type's manifest.
  No vector set covers Class 2 yet, so a Class 2 claim cannot be tested here.
- There is one **producer** class.

## The drafts

Case counts come from `python3 scripts/check_vector_index.py --print`, which
recomputes them from the files. "Corpus targets" is the revision the cases were
written from; the posted revision can be newer. Codes are named in full in each
set's README.

### Drafts whose vectors are in this repository

| Draft | Posted | Corpus targets | Roles | Vector sets (cases) |
|---|---|---|---|---|
| [`draft-mih-scitt-agent-action-capsule`](https://datatracker.ietf.org/doc/draft-mih-scitt-agent-action-capsule/) | -07 | -04 to -07; the ML-DSA and CNSA 2.0 sets and three `decision_id` cases need -07 (below the table); -08, not yet posted, for `vectors/json-encoding/` and one chain case (below the table) | producer, verifier | `vectors/capsule/` (199), `provenance-mode-vectors/` (54), `vectors/producer-envelope/` (50), `vectors/json-nesting/` (9), `vectors/cross-language/` (74, shared inputs; the capsule draft cites its `cll-ed25519-vectors.json`); for -07 also `vectors/pq-mldsa/` (57, of which the 6 in `same-key/` belong to the Bundle draft) and `vectors/cnsa-sha384/` (31); for -08 also `vectors/json-encoding/` (15) |
| [`draft-mih-agent-evidence-request`](https://datatracker.ietf.org/doc/draft-mih-agent-evidence-request/) | -04 | -00 to -03 | requester, responder | `vectors/evidence-request/` (280, of which the 22 in `signature-algorithms.json` need -05, not yet posted) |
| [`draft-mih-zhang-agent-disclosure-bundle`](https://datatracker.ietf.org/doc/draft-mih-zhang-agent-disclosure-bundle/) | -04 | -00 to -04, by set | packer, verifier | see [Bundle sets](#bundle-sets) |
| [`draft-mih-agent-disclosure-envelope`](https://datatracker.ietf.org/doc/draft-mih-agent-disclosure-envelope/) | -00 | -00 | producer, verifier | `vectors/disclosure-envelope/` (9) |
| [`draft-mih-agent-evidence-layer`](https://datatracker.ietf.org/doc/draft-mih-agent-evidence-layer/) | -01 | -01 | log writer, log reader | `vectors/evidence-layer/padding/` (17), `vectors/evidence-layer/retention/` (12) |
| [`draft-mih-agent-settlement-records`](https://datatracker.ietf.org/doc/draft-mih-agent-settlement-records/) | -01 | -01 | producer (payer, payee), verifier | `vectors/settlement/` (44) |
| [`draft-mih-sato-agent-accountability-composition`](https://datatracker.ietf.org/doc/draft-mih-sato-agent-accountability-composition/) | -02 | no -02 pack exists; see [Gaps](#gaps) | verifier | `vectors/interop/` (11), joins only |
| [`draft-mih-agent-bilateral-attestation`](https://datatracker.ietf.org/doc/draft-mih-agent-bilateral-attestation/) | -03 | no corpus of its own; see [Gaps](#gaps) | producer, verifier | four cross-party cases inside `vectors/capsule/` |

Three `vectors/capsule/` cases cover `decision_id`, an optional top-level field
that -07 defines. Only `neg-decision-id-not-string` needs -07: its failure at
check 1 comes from -07's rule that the field is a string. -06 does not define
the field, and under its rule that every member except `capsule_id` goes into
`capsule_id`, `pos-v05-decision-id-no-effect` verifies and
`neg-decision-id-tampered` fails check 2 just as they do under -07.

`neg-chain-parent-digest-alg-unsupported` needs -08. Its parent is in the store,
but its content does not recompute to the identifier the child names, which
-08's check 6 makes a failure. -07 names only a missing chain parent.

What a case's expected result makes normative:

| Draft | Match these | Diagnostic |
|---|---|---|
| Agent Action Capsule | `capsule_id_recomputed`, and `canonical_preimages.capsule_id` byte for byte where present; `ok`; the set of `check` numbers among findings of severity `error`; `declared_retention`, and none reported where the case has no such member. For a store case, the same for each entry of `results`. Producer Envelopes: `ok`. JSON nesting: `accept`, `jcs_sha256`. Ed25519 cases: accept or refuse. ML-DSA: `ok`, or the record `verdict`. A runtime without ML-DSA reports `without_mldsa`, never a pass. CNSA 2.0 (`cnsa-sha384/`): `ok`, and `capsule_id_recomputed` for a Capsule case. JSON encoding (`json-encoding/`, -08): `accept`, and `jcs_sha256` for an accepted case. | finding `code`, `detail`, severity, `info` and `warning` findings; `finding_codes` of the envelope, ML-DSA and CNSA 2.0 sets; `error_codes` of the CNSA 2.0 Capsule cases; the stage at which a JSON-encoding case is refused, and its `class` |
| Evidence Request | `well_formed`, or the exact refusal reason; every request and artifact digest; resolution to an artifact or to the exact refusal reason; `carries` and `cites`; a refusal's `signature`, `reason_registered` and `conformant`; the outcome state, and never a state in `must_not_record_as`, `must_not_classify_as` or `must_not_show_as`; caller invariance; retention classification; a history card's `valid` | a history card's `finding`: the draft does not name those codes |
| Disclosure Envelope | `ok`; the wrapped Capsule's result, as for the capsule draft; `disclosures_checked` and `disclosures_matched`; each `disclosure_findings` member and code | severity, `detail` |
| Evidence Layer | `valid`; the recomputed padding `capsule_id` | `reason` and `member`: the draft states the rules but names no codes |
| Settlement Records | `conforming`; each `failures` code the draft's Failures table defines; each settlement's derived payment and delivery state | informational findings (the state they lead to, `unjoined`, still counts); `capsule_invalid`, `envelope_invalid` and `envelope_key_unresolved`, which the draft does not define |
| Composition | in `vectors/interop/`: `verified` and the stage that fails; for the candidate revoked-grant cases (`pos-composition-grant-*` and the `neg-composition-` grant, receipt and revocation cases) also `permitted`, which the three twins differ in | everything else |
| Bilateral Attestation | as for the capsule draft | as for the capsule draft |

The capsule draft also has a verifier report derived modes (`attestation_mode`,
`effect_mode`, `ledger_mode`). They are neither a verdict nor a failed check, so
they do not decide a pass. A run record states the agreement on its own line.

Evidence Request cases divide by role. A **requester** runs `carries`, `digest`,
`refusal`, `refusal-imported`, `refusal-02`, `outcomes`, `invariance`,
`retention`, `carriage`, `unavailable-window` and `history-card-2`. A
**responder** runs `request`, `categories`, `resolution` and
`checkpoints-range`, and `digest` too. The
[set's README](vectors/evidence-request/README.md) says how to run each file.

#### Bundle sets

| Set | Cases | From revision | Match these |
|---|---|---|---|
| `vectors/bundle/vectors.json` | 14 | -00 | `graph_closure`, `interval_coverage`, `per_record_membership`, `disclosures` |
| `vectors/bundle/report-single-record.json` | 3 | -00 | the same claims, from `expected` |
| `vectors/bundle/composed/` | 9 | -01 | `composed_digest`, `canonical_preimage`, member results, closure, joins, corroboration |
| `vectors/bundle/composed-controller-binding/` | 15 | -02 | the same |
| `vectors/bundle/composed-history/` | 30 | -03 | the same |
| `vectors/bundle/composed-key-source/` | 21 | -03 | the same |
| `vectors/bundle/composed-signature-profiles/` | 50 | -03 | each signature's `state` |
| `vectors/pq-mldsa/same-key/` | 6 | -04 | as for `composed/` |
| `vectors/bundle/producer-key/` | 10 | -01, -03 | `bundle_digest`, `signature`, `declared_producer_keys`, `stamp` |
| `vectors/bundle/record-keys/` | 35 | -05 | `producer_signature`, `key_source`, `malformed_block`, `ignored`, `stamp` |
| `vectors/bundle/certificate-mode/` | 24 | -02 | the three claims; the finding codes -04 names |
| `vectors/bundle/non-record-leaves/` | 26 | -02 | the three claims; the finding codes -04 names |
| `vectors/bundle/category-coverage/` | 38 | -02, -04 | each `category_coverage_*` result |
| `vectors/bundle/parent-log-witness/` | 46 | -03 | `extension_status`; the `parent_witness_*` codes -04 names |
| `vectors/bundle/fragment/` | 7 | Fragment Codec | token and payload, both ways (packer and reader) |
| `vectors/bundle/strict/` | 182 | -01, plus verifier extensions | the three claims; see below |
| `vectors/bundle/verifier-batch/` | 32 | not stated by the set | the three claims; see below |

"The three claims" are graph closure, interval coverage and per-record
membership. The draft has a verifier report them separately and never merge
them.

The overall verdict `VALID`, `INCOMPLETE` or `INVALID` is **not in the Bundle
draft**. [`vectors/bundle/strict/README.md`](vectors/bundle/strict/README.md)
defines it, with its own claims and codes. A Bundle conformance claim does not
need it. An implementation that offers strict mode should match it too, and
should report that result separately as "strict mode", not as the draft.

### Drafts whose vectors are in other repositories

Pinned to full commits. Use the pinned files, not a branch.

| Draft | Posted | Roles | Repository and commit |
|---|---|---|---|
| [`draft-mih-scitt-checkpointed-local-log`](https://datatracker.ietf.org/doc/draft-mih-scitt-checkpointed-local-log/) (CLL) | -04 | log writer, log reader (checkpoint verifier) | [`checkpointed-local-log`](https://github.com/action-state-group/checkpointed-local-log/tree/f3636d014e8f978d406d22eef9efd966ac9fa1c2) at `f3636d014e8f978d406d22eef9efd966ac9fa1c2` |
| [`draft-mih-sokolov-scitt-payload-binding`](https://datatracker.ietf.org/doc/draft-mih-sokolov-scitt-payload-binding/) (CPB) | -06 | producer, verifier | [`scitt-payload-binding`](https://github.com/action-state-group/scitt-payload-binding/tree/cc098b9f3562a162dba21bf93339ccf91dece167) at `cc098b9f3562a162dba21bf93339ccf91dece167` |
| [`draft-mih-sokolov-cose-deterministic-encodings`](https://datatracker.ietf.org/doc/draft-mih-sokolov-cose-deterministic-encodings/) | -04 | producer, verifier | [`cose-deterministic-encodings`](https://github.com/action-state-group/cose-deterministic-encodings/tree/7a2a93eabaf8ab4cbccb0ddd439fdb6ee784cc00) at `7a2a93eabaf8ab4cbccb0ddd439fdb6ee784cc00` |

| Draft | Path | Cases | Match these |
|---|---|---|---|
| CLL | `mmr-profile-01-vectors/vectors.json` | 10 logs, 4 Appendix A entries | leaf values, node values, accumulators, proofs |
| CLL | `cll-02-vectors/vectors.json` | 22 sizes, 4 checkpoints, 15 negative | node values and commitments byte for byte; whether each checkpoint holds, and for a refusal the check that fails (`failure_code` is diagnostic) |
| CLL | `cll-03-signature-vectors/vectors.json` | 26 cases, 3 key identifiers | key identifiers; valid or refused (the refusal code is diagnostic) |
| CLL, -04 only | `receipt-continuity-vectors/vectors.json` | 42 `counting`, 3 `sets`, 20 `service` | whether a Receipt counts; the counted services. `service` is for a Transparency Service |
| CPB | `vectors/jcs/`, `vectors/as-transmitted/` | 2, 2 | digest and pre-image bytes; refuse each case marked `must_fail` |
| CPB | `vectors/typed-refs/` | 11 | digest; refuse each case marked `must_fail` |
| CPB | `vectors/representation-contrast/` | 1 | both digests, and that they differ |
| CPB | `vectors/subject-binding-diff/` | 5 | the `jcs` side |
| CPB | `vectors/profile-independence/` | 2 | pass the conforming case, refuse the other |
| CPB | `vectors/registry/` | 2 lookups over 2 snapshots | `expected_verdict` |
| COSE deterministic encodings | `vectors/vectors.json` | 10 `emit`, 4 `reject`, 35 `verify` | preimage, payload and protected header bytes; that a producer refuses; `outcome` (`reason` is diagnostic) |

Notes:

- **CLL.** -04 was posted on 2026-12-15 and cites all four sets. The first three
  are the -03 bar. `cll-02-vectors` logs use the -02 leaf value, so take leaf
  values from `mmr-profile-01-vectors`. The header label in
  `receipt-continuity-vectors` is a private-use placeholder until IANA assigns
  one. `checkpoint-conformance-vectors/` pins an older checkpoint form than
  -03's and is not part of the bar.
- **CPB.** Algorithm `jcs-n` was withdrawn on 2026-08-18. `vectors/jcs-n/`,
  `vectors/domain-transforms/` and `vectors/multimodal/` use it, so they apply
  only to a verifier that evaluates historical `jcs-n` records.
  `vectors/cpb-check/` tests the grammar checker tool.
- **COSE deterministic encodings.** The header parameter label in the vectors is
  suggested, not assigned.

<details>
<summary>Recount the external sets</summary>

```bash
git clone https://github.com/action-state-group/checkpointed-local-log
git -C checkpointed-local-log checkout f3636d014e8f978d406d22eef9efd966ac9fa1c2
git clone https://github.com/action-state-group/scitt-payload-binding
git -C scitt-payload-binding checkout cc098b9f3562a162dba21bf93339ccf91dece167
git clone https://github.com/action-state-group/cose-deterministic-encodings
git -C cose-deterministic-encodings checkout 7a2a93eabaf8ab4cbccb0ddd439fdb6ee784cc00
python3 -I - <<'EOF'
import json, pathlib
def show(path, *lists):
    d = json.loads(pathlib.Path(path).read_text())
    print(path, {k: len(d[k]) for k in lists})
cll = "checkpointed-local-log/"
show(cll + "mmr-profile-01-vectors/vectors.json", "logs", "appendix_a")
show(cll + "cll-02-vectors/vectors.json", "sizes", "checkpoints", "negative")
show(cll + "cll-03-signature-vectors/vectors.json", "cases", "rfc9964_kids")
show(cll + "receipt-continuity-vectors/vectors.json", "counting", "sets", "service")
show("cose-deterministic-encodings/vectors/vectors.json", "emit", "reject", "verify")
for name in ("jcs", "as-transmitted", "typed-refs", "representation-contrast",
             "subject-binding-diff", "profile-independence", "registry"):
    files = list(pathlib.Path("scitt-payload-binding/vectors", name).rglob("*.json"))
    print("scitt-payload-binding/vectors/" + name, len(files))
EOF
```

`registry` prints 4: two lookup cases and the two snapshots they read.

</details>

## Independent runs

Implementations written outside Action State Group, with a public record. Each
line gives what its record publishes, at the revision and commit it used. None
is a run of every set its draft has today.

| Draft | Implementation | What the record shows |
|---|---|---|
| Agent Action Capsule -05 | [Palimpsests](https://github.com/Assault-Consulting/Palimpsests/tree/282bf932c83994fa1a6986454620a7929464b821/docs/interop/aac-verification-run-2), run 2 (Python) | 94 of 94 identifiers, 91 of 94 verdicts, 55 of 94 on its own strict criterion, at AAC tag `v0.6.0`. Scored against the rule [below](#palimpsests-run-2-against-the-rule). AI assistance disclosed. |
| Agent Action Capsule -04; Producer Envelope; Disclosure Envelope -00; Bundle -00 | [brutor-aac](https://github.com/brutor-ai/brutor-agent-control/tree/a8af998987d3c4e26804c0580893a4d067c98fdf/core-gateway/crates/brutor-aac) (Rust) | Vendors AAC vectors at `8a4931e39d17e55975b7c0e91418a7618f0603d4`: 89 capsule, 8 envelope, 7 disclosure-envelope and 12 bundle cases. On the capsule cases its tests compare verdict, identifier, derived modes and every finding's check, severity and code, which is stricter than the rule. On the bundle cases they compare graph closure and disclosures only. The tests [pass in its public CI](https://github.com/brutor-ai/brutor-agent-control/actions/runs/49520040405/job/152456819191) at `a8af998987d3c4e26804c0580893a4d067c98fdf`. |
| Agent Action Capsule, identity only; Producer Envelope; JSON nesting | [Spellguard's Go audit checker](https://github.com/Spellguard/spellguard/tree/95056d60766355ef7af4cb5a20daeb6727493632/packages/audit-verify/go), no dependencies | [Its README](https://github.com/Spellguard/spellguard/blob/95056d60766355ef7af4cb5a20daeb6727493632/packages/audit-verify/testdata/aac-vectors/README.md) reports, on AAC vectors at `070dda056b2d339cb70a67791548009ea571146e`: the identifiers of all 144 capsule cases, all 49 envelope cases and all 9 nesting cases. It does not check the verdict of 70 capsule cases, and lists them by rule. It also runs older CLL sets that are not part of the bar above. Disclosure: Spellguard's separate TypeScript checker uses Action State Group libraries, and the two teams work on that integration. |
| CLL -02 | [The HORIZONs](https://github.com/ogasurfproject-jpg/horizon-shield) | [Pull request 219](https://github.com/ogasurfproject-jpg/horizon-shield/pull/219): the 39 node values and 22 commitments of `cll-02-vectors`, and 1,651 inclusion and 77 consistency proofs over its own ledger. [Pull request 221](https://github.com/ogasurfproject-jpg/horizon-shield/pull/221): 26 proof cases read by two readers, 26 of 26 each. |
| CLL -03, checkpoint signatures | [The HORIZONs](https://github.com/ogasurfproject-jpg/horizon-shield/tree/6e8315827e885ddc0d6d9943b6d539c0ce959250/tools/cll_signed_checkpoint_reader) (Python) | [26 of 26](https://github.com/action-state-group/checkpointed-local-log/issues/272#issuecomment-7623502956) on `cll-03-signature-vectors`; `checkpoint-conformance-vectors` [reproduced in the pre-03 wire form, with four points](https://github.com/action-state-group/checkpointed-local-log/issues/272#issuecomment-7638611620). Both at `ed8cd5e00550d0aeab17df09888857c30074584b`. AI assistance disclosed. |
| CLL -03, signed checkpoints | Justin Dobson ([sebbi.pro](https://sebbi.pro)) | [75 of 75](https://github.com/action-state-group/checkpointed-local-log/issues/272#issuecomment-7687615513) over `cll-03-signature-vectors` and `cll-02-vectors` at `78343b59fd4084b576006857b50679818531c0b5`, from the draft text and the published vectors only. Justin Dobson is a listed Contributor to `draft-mih-scitt-common-layer`. |
| CPB -02 | [receipt-verify](https://github.com/LembaGang/receipt-verify/tree/6434245a8ce59829e83063fc734fca52f7ff269c/cpb) (TypeScript) | [16 of 16 comparisons](https://github.com/LembaGang/receipt-verify/blob/6434245a8ce59829e83063fc734fca52f7ff269c/cpb/T3_RESULTS.external.md) over the 4 `subject-binding-diff` vectors then published, at `e0ad1c7e0b0248b9aed25c747f174548cb8e141d`. Its record lists what it did not run, typed references included. |
| CPB -02, canonicalization only | [cedulon](https://github.com/dogrucanemek-alt/cedulon/blob/3adb707c4c92e3314200ada3c4fc4d54f5d3752f/interop/cpb-02/README.md) | 4 of 4 `subject-binding-diff` vectors under `jcs`, at `eba249c8518bbf417068fb911f7bafa66e214d12`. |
| Evidence Request -02, requester side | [agent-evidence-verifier](https://github.com/BeauGieskens/agent-evidence-verifier/tree/f94d3e5c7906e1208627b44f23a93014f6675707) (Rust), by Beau Gieskens in a personal capacity | Vendors AAC vectors at `65265948fff3bc0af4963020d58883644be2002a` with a runner for them. Its README publishes no case count, so none is given here. The README says which modules were written by hand and which were written by an AI model. |

To add or correct a line, open an issue or a pull request with the public record.

### Palimpsests run 2 against the rule

The run predates this file and used a stricter test of its own: 55 of 94 counts
a difference in any finding, informational ones included. Its per-case results
are published, so they can be scored against the rule:

| Corpus | Identifiers | Verdict | Failed checks | All three | Derived modes |
|---|---|---|---|---|---|
| capsule | 94 of 94 | 91 of 94 | 91 of 94 | **91 of 94** | 88 of 94 |
| provenance mode | 24 of 24 | 22 of 24 | 22 of 24 | **22 of 24** | 24 of 24 |

The capsule misses are `reference-bad-capsule-id`, `reference-same-hex-other-type`
and `reference-unregistered-capsule-token`. The provenance misses are
`neg-provenance-mode-contemporaneous-orphaned-fields` and its `-v05` twin. Under
the rule the run is close to the bar and does not meet it. It covers the 94
capsule cases of `v0.6.0`, not the set as it is now.

This scoring is ours, not Palimpsests'. To reproduce it:

```bash
curl -sSfLo results-headline.json https://raw.githubusercontent.com/Assault-Consulting/Palimpsests/282bf932c83994fa1a6986454620a7929464b821/docs/interop/aac-verification-run-2/results-headline.json
python3 -I - results-headline.json <<'EOF'
import hashlib, json, sys
raw = open(sys.argv[1], "rb").read()
print("sha256", hashlib.sha256(raw).hexdigest())
failed = lambda r: {f["check"] for f in r["findings"] if f["severity"] == "error"}
differs = lambda r, what: any(x.startswith(what) for x in r["reasons"])
for name, rows in json.loads(raw).items():
    ids = [r["capsule_id_identical"] for r in rows]
    oks = [not differs(r, "ok ") for r in rows]
    checks = [failed(r["ours"]) == failed(r["theirs"]) for r in rows]
    modes = [not differs(r, "derived.") for r in rows]
    rule = [all(t) for t in zip(ids, oks, checks)]
    print(f"{name}: identifiers {sum(ids)}/{len(rows)}, verdict {sum(oks)}/{len(rows)},",
          f"failed checks {sum(checks)}/{len(rows)}, all three {sum(rule)}/{len(rows)},",
          f"derived modes {sum(modes)}/{len(rows)}")
    print("  misses:", *[r["name"] for r, ok in zip(rows, rule) if not ok])
    print("  store cases:", {r["name"]: r["reasons"] for r in rows if r.get("store")})
EOF
```

The file's SHA-256 is
`df0f45b9ef8717049502c3221a8be98d6061aa5ecd3e83b6e4254c2a991eed39`. For a store
case the file keeps the findings of the last record only, but its `reasons`
cover every record. The last line prints them: none is a verdict or `error`
difference.

## Gaps

What nobody outside has run, or what cannot be run yet. These are the most
useful places to start; the open call is
[issue 870](https://github.com/action-state-group/agent-action-capsule/issues/870).

We know of no independent run for the following. A Bundle run is claimed in
[issue 871](https://github.com/action-state-group/agent-action-capsule/issues/871).

- **Disclosure Bundle**, beyond graph closure and disclosures on the 12 Bundle -00
  cases in brutor-aac's tests.
- **Disclosure Envelope**, on the full current set. brutor-aac has 7 of its cases.
- **Evidence Layer**, **Settlement Records** and **COSE deterministic encodings**.
- **Evidence Request, responder side.**
- **Agent Action Capsule** verdicts and failed checks on the full current set, and
  the ML-DSA sets. Palimpsests ran the 94 cases of `v0.6.0`; Spellguard's Go
  checker covers identifiers on the 144 cases of its pinned commit, but not every verdict.
- **CPB** typed references, registry lookups and profile independence.

Vectors are missing for:

- **Composition.** The draft defines its own cross-slot pack. The one published,
  [EMILIA Protocol's 27 cases](https://github.com/emiliaprotocol/emilia-protocol/tree/30916c802dcb60251f6af5e0999912a6306117c3/examples/composition/cross-slot-conformance-v1),
  pins -00, and the draft calls it a candidate until a second party runs it.
  There is no -02 pack, so -02 conformance cannot be tested yet. The 11 cases in
  `vectors/interop/` test joins to a Capsule only. Runs by the draft's
  co-authors are not counted as independent. One candidate case sits beside
  them, a grant revoked before the action ran
  (`vectors/interop/composition/REVOKED-GRANT.md`): three `pos-` cases with their
  answers (no, yes, undecided) and fifteen `neg-` cases that must fail at a named stage.
  `VECTORS.md` counts all eighteen for `vectors/interop/`, so its 29 are the 11
  earlier cases and these eighteen. Its
  grant, revocation and time receipt are local to the case, no run by a second
  party exists, and it does not make a -02 pack.
- **Bilateral Attestation.** No corpus of its own. The only cases are four in the
  capsule set: `pos-cross-party-full-bilateral`,
  `pos-cross-party-acknowledged-receipt`, `pos-cross-party-unilateral-fallback`
  and `neg-cross-party-overclaim`.
- **Evidence Request -04.** The cases stop at -03, so a claim names -03. The
  HTTP API, requester authentication and the other -04 additions have none.
- **Evidence Layer** beyond padding records and the `UNDISCLOSED` state.
- **Agent Action Capsule, Class 2.**

## Run record

Publish this in your own repository and link it from an issue here. A result
below the bar is worth publishing: list the cases that differ and say whether
you think the text or the vector is wrong.

```markdown
# Run record: <implementation> against <draft>-<revision>

- Implementation: <name, repository, full commit, license>
- Language and dependencies: <include any library that does JCS, CBOR, COSE or signatures>
- Who ran it, and any tie to the draft's authors or to Action State Group: <...>
- Role claimed: <producer | verifier | requester | responder | packer | log writer | log reader>
- Draft and revision implemented: <draft-...-NN>
- Written from: <draft text and vectors only | also read or ported: ...>
- Vector repository and full commit: <...>
- Vector sets run: <paths>
- Vector sets of this draft not run: <paths, and why>
- SHA256SUMS check: <command, result; "set has none" where that is so>
- Date and exact command: <...>
- AI assistance: <none | which tool, for what>

## Result against the rule

| Set | Cases | Identifiers and digests | Verdict | Failed checks or codes | All three |
|---|---|---|---|---|---|
| <path> | <n> | <n of n> | <n of n> | <n of n> | <n of n> |

Derived modes (capsule draft only): <n of n>
Strict mode (Bundle only, optional): <n of n>

## Every case that differs

| Case | Expected | Got | Text or vector? |
|---|---|---|---|

## Per-case results

<link to a machine-readable file, one entry per case, with its SHA-256>
```

[Palimpsests' run record](https://github.com/Assault-Consulting/Palimpsests/blob/282bf932c83994fa1a6986454620a7929464b821/docs/interop/aac-verification-run-2/RUN-RECORD.md)
is a good model.
