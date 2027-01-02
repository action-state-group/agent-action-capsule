import type { RecordKeySource } from "./record-keys.js";
import type {
  BundleVerificationResult,
  ClaimResult,
  StrictBundleResult,
  StrictClaim,
  StrictClaimName,
  StrictRecordResult,
  VerifiedBundleContext,
  ExtensionInterpreterId,
  ExtensionResult,
} from "./bundle.js";
import { isProducerSelection, SELECTION_NOT_CHECKED_HERE } from "./bundle.js";
import { categoryCoverageFails } from "./category-coverage.js";
import { claimNoPosition } from "./cll-checkpoint.js";
import type { CountersignatureStamp } from "./countersignature-stamp.js";
import type { VerificationResult } from "./verify.js";

export type CheckStatus = "pass" | "withheld" | "fail" | "not_checked";

export interface CheckSummary {
  readonly name: string;
  readonly status: CheckStatus;
  /** Exactly five words -- never "proves"/"certificate"/"tamper-proof"/"first". */
  readonly result: string;
}

/** A receipt's grade WORD, read from the receipt header -- never a client-ladder word. */
export type ReceiptGradeWord = "consistency-verified" | "existence-and-time";

/**
 * How the verification page shows a receipt's grade. This runtime does not
 * check witness receipts, so the shown text says the grade is the receipt's
 * claim and never calls it verified. The grade word itself is unchanged.
 */
export const RECEIPT_GRADE_DISPLAY: Readonly<Record<ReceiptGradeWord, string>> =
  Object.freeze({
    "consistency-verified": "consistency claimed (not checked here)",
    "existence-and-time": "existence and time claimed (not checked here)",
  });

export interface ReceiptEntry {
  readonly witness: string;
  readonly grade: ReceiptGradeWord;
  readonly time: string;
}

/**
 * A checkpoint witnessed through a parent log (`parent-log-witness/v1`,
 * Evidence Bundle -03), drawn only when this runtime's strict check passed:
 * the receipts are over the parent log's checkpoint, never over the
 * Bundle's own, and `entries` of `of` is the extent the verifier computed.
 */
export interface ParentWitnessEntry {
  /** Log entries the witnessed checkpoint covers. */
  readonly entries: number;
  /** Log entries under the Bundle's checkpoint. */
  readonly of: number;
  /** `entries` equals `of`: every entry was witnessed. */
  readonly whole: boolean;
  /** The receipts over the parent checkpoint that verified. */
  readonly receipts: readonly {
    readonly witness: string;
    readonly keyId: string | null;
    /** The time the witness signed into the receipt, seconds since the epoch. */
    readonly registrationTime: number | null;
  }[];
}

export interface CompletenessStatement {
  readonly closureDepth?: number;
  readonly recordsMode?: string;
  readonly payloadsMode?: string;
  readonly suppressedFields: readonly string[];
}

/**
 * One supplied record's own standing under the checkpoint, read from the
 * verifier's per-record membership claim and nothing else. `checkpointed`
 * -- bound to the range root by its own inclusion proof, stated only when
 * the claim established coverage (see `CoverageStatement`); `uncheckpointed`
 * -- supplied with no membership entry at all (the verifier's
 * `membership_record_unbound`); `membership_invalid` -- a membership entry
 * was supplied but did not verify (`membership_proof_invalid`,
 * `membership_coordinates_missing`, `membership_coordinates_invalid`,
 * `membership_record_unknown`); `checkpoint_not_checked` -- the proof holds,
 * over a checkpoint that is unsigned or that nothing here checked, so a page
 * says "checkpoint not checked here" and never "checkpointed";
 * `unverified` -- the verifier never reached
 * this record's proof, or stopped on a finding that is not this record's
 * own (no memberships object, a certificate, range-proof or checkpoint
 * failure, a missing or duplicated sequence), so nothing about its standing
 * is established. A record's status is its own: it is never inherited from
 * a neighbour and never summarised away -- and never defaulted to
 * `checkpointed` by the absence of a finding.
 */
export type RecordCoverageStatus =
  | "checkpointed"
  | "uncheckpointed"
  | "membership_invalid"
  | "checkpoint_not_checked"
  | "unverified";

export interface RecordCoverage {
  readonly capsuleId: string;
  readonly status: RecordCoverageStatus;
}

/**
 * Whether the per-record membership claim established each supplied
 * record's standing. `established` -- the claim passed, or failed only
 * because some records are bound to no log position (the accepted
 * relaxation); `not_established` -- the claim failed on at least one
 * finding that is not a clean unbound record, named in `reason`;
 * `withheld` -- the claim was never evaluated (no checkpoint or no
 * certificate), so there is no standing to list at all.
 */
export type CoverageStatement =
  | { readonly status: "established" }
  | { readonly status: "not_established"; readonly reason: string }
  | { readonly status: "withheld"; readonly reason: string };

/**
 * The semantics cell of an uninterpreted extension whose block the bundle
 * digest covers. Exact user-facing wording: covered bytes are not understood
 * bytes, and this line never lets the first read as the second.
 */
export const EXTENSION_NOT_INTERPRETED =
  "Covered by the file's fingerprint; not interpreted by this page's checks";
/**
 * The same cell when the bundle digest could not be computed: nothing about
 * the block's bytes was verified either, so the line must not claim it.
 */
export const EXTENSION_NOT_INTERPRETED_NOT_COVERED =
  "Not covered by the file's fingerprint; not interpreted by this page's checks";
/**
 * The semantics cell of an extension a module this page ran shows, by
 * whether the bundle digest covers the block: a block a module shows is not
 * thereby covered, so the cell always says which.
 */
export const EXTENSION_SHOWN = Object.freeze({
  covered: "Shown by the page's module; covered by the file's fingerprint",
  notCovered:
    "Shown by the page's module; not covered by the file's fingerprint",
} as const);
/**
 * The same for an extension the core itself reads (the presentation header
 * and the countersignature stamp), which no module shows.
 */
export const EXTENSION_READ_BY_PAGE = Object.freeze({
  covered: "Read by this page itself; covered by the file's fingerprint",
  notCovered: "Read by this page itself; not covered by the file's fingerprint",
} as const);
// The interpreters that are part of the core, not of a page module.
const CORE_INTERPRETERS: ReadonlySet<ExtensionInterpreterId> = new Set([
  "presentation-header",
  "countersignature-stamp",
  "record-keys",
]);

/**
 * One row per `extensions` member, in kind order: its id, whether the bundle
 * digest covers it, and who (if anyone) applied its meaning. `interpreter`
 * is set only for a block this rendering actually interpreted.
 */
export interface ExtensionRow {
  readonly id: string;
  readonly integrity: "covered" | "not covered";
  readonly interpreter?: ExtensionInterpreterId;
  /** One of the shown, read-by-page or not-interpreted lines. */
  readonly semantics: string;
}

/**
 * The verification page's extension rows. `applied`, when given, is the set
 * of interpreters this rendering actually ran: an extension the library can
 * interpret but whose module did not render (a contract-report/v1 block when
 * no contract-report module drew the page, say) is shown as not interpreted, because here
 * its meaning was not applied. Omitted, the verifier's status stands.
 */
export function extensionRows(
  extensions: readonly ExtensionResult[],
  applied?: ReadonlySet<ExtensionInterpreterId>,
): readonly ExtensionRow[] {
  return extensions.map((extension): ExtensionRow => {
    const integrity = extension.integrityCovered ? "covered" : "not covered";
    if (
      extension.status === "interpreted" &&
      (applied === undefined || applied.has(extension.interpreter))
    )
      return {
        id: extension.kind,
        integrity,
        interpreter: extension.interpreter,
        semantics: (CORE_INTERPRETERS.has(extension.interpreter)
          ? EXTENSION_READ_BY_PAGE
          : EXTENSION_SHOWN)[
          extension.integrityCovered ? "covered" : "notCovered"
        ],
      };
    return {
      id: extension.kind,
      integrity,
      semantics: extension.integrityCovered
        ? EXTENSION_NOT_INTERPRETED
        : EXTENSION_NOT_INTERPRETED_NOT_COVERED,
    };
  });
}

export interface VerificationPageModel {
  readonly bundleDigest?: string;
  readonly checkpointRoot?: string;
  readonly checkpointSize?: number;
  readonly receipts: readonly ReceiptEntry[];
  /**
   * True when a checkpoint is supplied and no transparency-service receipt
   * covers it: none is carried, no strict witness check passed and no
   * parent-log witness passed. The checkpoint is then at most
   * producer-signed, so the log witnesses only itself.
   */
  readonly selfWitnessed: boolean;
  /** Present when the strict parent-log witness check passed. */
  readonly parentWitness?: ParentWitnessEntry;
  /** Every supplied record, in bundle order, with its own coverage status. */
  readonly records: readonly RecordCoverage[];
  /** Records with status `uncheckpointed`: unbound and nothing else wrong. */
  readonly uncheckpointedCount: number;
  readonly coverage: CoverageStatement;
  readonly completeness?: CompletenessStatement;
  readonly checks: readonly CheckSummary[];
  /** One row per supplied extension (empty when the bundle carries none). */
  readonly extensions: readonly ExtensionRow[];
  /** Which checks this page ran, which failed, and which it did not run. */
  readonly checkLists: VerificationCheckLists;
  readonly verifyIndependentlyLine: string;
}

const UNBOUND = "membership_record_unbound:";
// A membership entry that was supplied but rejected. The verifier emits
// coordinates_* and record_unknown BEFORE it binds the record, so each of
// those also gets a `membership_record_unbound` twin; the rejected entry wins
// over the twin. (`membership_seq_duplicate` is keyed by seq, not capsule_id,
// and cannot be attributed to a record from here.)
const INVALID =
  /^membership_(?:proof_invalid|coordinates_missing|coordinates_invalid|record_unknown):(.+)$/u;

function invalidRecordIds(verified: BundleVerificationResult): Set<string> {
  return new Set(
    verified.perRecordMembership.findings.flatMap((finding) => {
      const match = INVALID.exec(finding);
      return match === null ? [] : [match[1]!];
    }),
  );
}

/**
 * The capsule_ids of supplied records the verifier found bound to no log
 * position -- present in `records`, absent from `memberships`. These are the
 * only per-record membership findings that describe a record's coverage
 * rather than a broken proof: a record whose supplied entry was rejected is
 * not unbound, even though the verifier also emits the unbound finding for
 * it, and is left out here.
 */
export function unboundRecordIds(
  verified: BundleVerificationResult,
): readonly string[] {
  const invalid = invalidRecordIds(verified);
  return verified.perRecordMembership.findings.flatMap((finding) => {
    if (!finding.startsWith(UNBOUND)) return [];
    const id = finding.slice(UNBOUND.length);
    return invalid.has(id) ? [] : [id];
  });
}

// Per-record membership may fail solely because some supplied records are
// bound to no log position (the verifier's `membership_record_unbound`): real
// records that sit outside any checkpoint. That is coverage, not a broken
// proof -- every other record's inclusion proof still verified -- so the
// bundle renders, each such record carries its own `uncheckpointed` status,
// and the banner and verification page state how many there are. Any other
// membership finding (an invalid proof, bad coordinates, a missing sequence)
// still fails the bundle as a whole: `unboundRecordIds` leaves out a record
// whose supplied entry was rejected, so the counts below can only agree when
// every finding is a clean unbound record.
function membershipProvenOrUnbound(result: BundleVerificationResult): boolean {
  return (
    result.perRecordMembership.status === "pass" ||
    (result.perRecordMembership.status === "fail" &&
      result.perRecordMembership.findings.length > 0 &&
      result.perRecordMembership.findings.length ===
        unboundRecordIds(result).length)
  );
}

// A producer-selected Bundle, as the context reads it (bundle.ts
// readSelection, only when the strict checks do not refuse it): no interval
// to check, and each record's own inclusion proof read against the signed
// checkpoint, gated like any Bundle's membership. The strict checks run only
// where WebCrypto has Ed25519 (buildVerifiedBundleContext); a page in a
// browser without it has no strict result, so it refuses the Bundle there
// (test/checkpoint-browser.test.ts).
/**
 * The viewer's verification gate: what "verified" means for a page
 * (the company copy of verification-display-v0.md section 1). A result whose
 * strict checks refuse the Bundle (`strict.refusals`: a strict result, or a
 * context's) is never verified.
 */
export function bundleVerified(result: BundleVerificationResult): boolean {
  const selected = isProducerSelection(result);
  return (
    (result.strict?.refusals.length ?? 0) === 0 &&
    // Read here too: a page without Ed25519 has no strict refusal.
    !categoryCoverageFails(result.categoryCoverage) &&
    result.graphClosure.status === "pass" &&
    (selected
      ? !result.intervalCoverage.findings.includes("checkpoint_unverified")
      : result.intervalCoverage.status === "pass") &&
    membershipProvenOrUnbound(result) &&
    Object.values(result.capsuleResults).every((capsule) => capsule.ok) &&
    result.disclosures.every(
      (disclosure) =>
        disclosure.status === "disclosure_match" ||
        disclosure.status === "withheld",
    )
  );
}

/**
 * Whether a page may show the Bundle's records: {@link bundleVerified}, or
 * nothing failed and the only shortfall is a checkpoint that was not checked
 * (unsigned, or signed with no key here to check it). A page shows such a
 * Bundle as incomplete. A well-formed empty-history Bundle with nothing
 * failed is drawn too, as no history: it holds no records. This accepts
 * nothing: a caller deciding whether to rely on a Bundle uses
 * {@link bundleVerified} or the strict verdict. It is Go's `bundle.Drawable`.
 */
export function bundleDrawable(result: BundleVerificationResult): boolean {
  // An unchecked value is never returned; the records are still shown.
  const shown = {
    ...result,
    disclosures: result.disclosures.filter(
      (disclosure) => disclosure.status !== "disclosure_unchecked",
    ),
  };
  return bundleVerified(overStatedCheckpoint(shown)) || showsNoHistory(shown);
}

/**
 * A well-formed empty-history Bundle with nothing wrong: it passes the gate
 * every Bundle goes through ({@link bundleVerified}) once the claims that had
 * no record to run on are read as holding, and nothing that gate does not read
 * failed either. "No history" is never said beside a check the page shows as
 * failed.
 */
function showsNoHistory(result: BundleVerificationResult): boolean {
  return (
    result.history !== undefined &&
    bundleVerified(overNoRecords(result)) &&
    // Not read by that gate: the checkpoint (an empty history has no proof
    // claim that would carry its failure, and without Ed25519 there is no
    // strict refusal), the bundle digest and a composed/v1 block.
    result.historyCheckpoint?.status !== "fail" &&
    result.bundleDigest !== undefined &&
    result.extensions.every((e) => e.composed?.status !== "fail")
  );
}

/** `result` with a claim that had no record to run on read as holding. */
function overNoRecords(
  result: BundleVerificationResult,
): BundleVerificationResult {
  const read = (claim: ClaimResult): ClaimResult =>
    claim.status === "withheld" &&
    claim.findings.length === 1 &&
    claim.findings[0] === "no_records"
      ? { ...claim, status: "pass" }
      : claim;
  return {
    ...result,
    intervalCoverage: read(result.intervalCoverage),
    perRecordMembership: read(result.perRecordMembership),
  };
}

/**
 * `result` with a claim that is withheld for its checkpoint alone read as its
 * proof reads: it holds, over a checkpoint nobody checked.
 */
function overStatedCheckpoint(
  result: BundleVerificationResult,
): BundleVerificationResult {
  // checkpoint_later_form only says why the checkpoint was not checked.
  const overCheckpoint = (finding: string): boolean =>
    finding === "checkpoint_unverified" || isLaterFormFinding(finding);
  const read = (claim: ClaimResult): ClaimResult =>
    claim.status === "withheld" &&
    claim.findings.includes("checkpoint_unverified") &&
    claim.findings.every(overCheckpoint)
      ? { ...claim, status: "pass" }
      : claim;
  return {
    ...result,
    // A producer selection has no interval to read, only that note on it.
    intervalCoverage: isProducerSelection(result)
      ? {
          ...result.intervalCoverage,
          findings: result.intervalCoverage.findings.filter(
            (finding) => !overCheckpoint(finding),
          ),
        }
      : read(result.intervalCoverage),
    perRecordMembership: read(result.perRecordMembership),
  };
}

/**
 * The one `INVALID` a page still shows: nothing failed but records that are
 * not yet checkpointed (`strict.refusals`). A page states it as incomplete.
 */
function notYetCheckpointed(strict: StrictBundleResult | undefined): boolean {
  return strict?.verdict === "INVALID" && strict.refusals.length === 0;
}

/**
 * {@link notYetCheckpointed} where there is no strict result (no Ed25519
 * here): the page's own checks find nothing wrong but records with no
 * membership entry at all. A malformed entry or a broken proof is a failure.
 */
function notYetCheckpointedHere(
  bundle: unknown,
  result: BundleVerificationResult,
): boolean {
  return (
    result.perRecordMembership.status === "fail" &&
    claimNoPosition(
      object(bundle) ?? {},
      result.perRecordMembership.findings,
    ) &&
    bundleDrawable(result)
  );
}

/**
 * The claim's findings that are not unbound records, one name each with
 * any `:id` / `:seq` suffix removed, in first-seen order. An unbound twin
 * of a rejected entry is left out: that record is already named by the
 * finding that rejected it.
 */
function nonUnboundFindings(verified: BundleVerificationResult): string[] {
  const names: string[] = [];
  for (const finding of verified.perRecordMembership.findings) {
    if (finding.startsWith(UNBOUND)) continue;
    const name = finding.split(":", 1)[0]!;
    if (!names.includes(name)) names.push(name);
  }
  return names;
}

export function coverageStatement(
  verified: BundleVerificationResult,
): CoverageStatement {
  const claim = verified.perRecordMembership;
  if (claim.status === "withheld")
    return { status: "withheld", reason: claim.findings.join(", ") };
  if (claim.status === "pass") return { status: "established" };
  // A page that rejected the claim names no finding (bundle.ts readSelection).
  if (claim.findings.length === 0)
    return { status: "not_established", reason: "rejected" };
  const reasons = nonUnboundFindings(verified);
  return reasons.length === 0
    ? { status: "established" }
    : { status: "not_established", reason: reasons.join(", ") };
}

function recordCoverage(
  bundle: Record<string, unknown>,
  verified: BundleVerificationResult,
  coverage: CoverageStatement,
): RecordCoverage[] {
  const unbound = new Set(unboundRecordIds(verified));
  const invalid = invalidRecordIds(verified);
  const bound = [
    ...verified.intervalCoverage.findings,
    ...verified.perRecordMembership.findings,
  ].includes("checkpoint_unverified")
    ? "checkpoint_not_checked"
    : "checkpointed";
  return (Array.isArray(bundle.records) ? bundle.records : []).flatMap(
    (record): RecordCoverage[] => {
      const capsuleId = object(record)?.capsule_id;
      if (typeof capsuleId !== "string") return [];
      return [
        {
          capsuleId,
          status: invalid.has(capsuleId)
            ? "membership_invalid"
            : unbound.has(capsuleId)
              ? "uncheckpointed"
              : coverage.status === "established"
                ? bound
                : "unverified",
        },
      ];
    },
  );
}

/**
 * The checks the verification page names in its derived lists (presentation
 * contract section 6.1), in the order the lists draw them.
 *
 * - `record-digests`: each record's capsule ID recomputed from its contents
 *   (Class 1 check 2);
 * - `record-rules`: the other Class 1 checks on each record (required
 *   fields, effects, verdict, chain parent, assurance claims);
 * - `closure`: the graph closure from the root to the stated depth;
 * - `range`: the completeness certificate's range over the log;
 * - `membership`: each record's inclusion at its log position;
 * - `checkpoint-signature`: the COSE signature on the log's checkpoint;
 * - `disclosures`: each disclosed value against its committed digest;
 * - `countersignatures`: each countersign/v1 signature over the bundle digest;
 * - `composed`: a composed/v1 block, its member bundles and its digest;
 * - `cited-signers`: the producer signature on the records a page module
 *   cites as signers (a Close and the records that link to it);
 * - `producer-signatures`: the producer signature on every record;
 * - `witness-receipts`: the witness receipts the bundle carries;
 * - `parent-log-witness`: a parent-log-witness/v1 chain and the receipts
 *   over its parent log's checkpoint;
 * - `countersignature-types`: a countersignature of a type this runtime does
 *   not check;
 * - `countersignature-receipts`: a receipt carried with a countersignature.
 */
export const VERIFICATION_CHECK_IDS = Object.freeze([
  "record-digests",
  "record-rules",
  "closure",
  "range",
  "membership",
  "checkpoint-signature",
  "disclosures",
  "countersignatures",
  "composed",
  "cited-signers",
  "producer-signatures",
  "witness-receipts",
  "parent-log-witness",
  "countersignature-types",
  "countersignature-receipts",
] as const);
export type VerificationCheckId = (typeof VERIFICATION_CHECK_IDS)[number];

/**
 * The page's own checks, split by what happened to each here. Every entry is
 * read from this runtime's verification result, its countersignature
 * classification and what its page module checked; none is read from a claim
 * in the bundle. `page`: the check ran here and passed. `failed`: it ran here
 * and did not pass, so it is never listed as checked. `notChecked`: the
 * bundle carries what the check needs, and this runtime does not run it or
 * could not complete it.
 */
export interface VerificationCheckLists {
  readonly page: readonly VerificationCheckId[];
  readonly failed: readonly VerificationCheckId[];
  readonly notChecked: readonly VerificationCheckId[];
  /**
   * True when the checkpoint signature is not checked although the claims
   * that rest on it passed (the verifier recorded `checkpoint_unverified`).
   */
  readonly passedWithoutCheckpoint: boolean;
  /**
   * For each record whose signature verified under an ML-DSA key, who
   * supplied that key: the caller or the Bundle's record-keys/v1 block.
   * Absent when there is none.
   */
  readonly recordKeySources?: readonly {
    readonly capsuleId: string;
    readonly source: RecordKeySource;
  }[];
}

/** Added to the producer-signatures line for each source of an ML-DSA key. */
export const RECORD_KEY_SOURCE_NOTES: Readonly<
  Record<RecordKeySource, string>
> = Object.freeze({
  caller: "ML-DSA signatures were verified with a key the caller supplied.",
  bundle:
    "ML-DSA signatures were verified with a key this file carries, which does not show whose key it is.",
});

/** What else this runtime checked, beyond the verification result. */
export interface CheckListInputs {
  /** The countersignature classification the page draws. */
  readonly stamps?: readonly CountersignatureStamp[];
  /** True when the rendered page module checked the signers it cites. */
  readonly citedSigners?: boolean;
  /**
   * The strict result this runtime reached (the context's `strict`): with
   * it, the producer signatures and the checkpoint signature were checked
   * here.
   */
  readonly strict?: StrictBundleResult;
}

/** The state a page's banner states (presentation contract section 6.2). */
export type VerifyState =
  | "checking"
  | "verified"
  | "incomplete"
  | "failed"
  | "unable";

/**
 * The banner's line for each state: the core's fixed text, which no module,
 * wording pack or bundle supplies. It names no internal token; the line
 * under it does (`data-banner-detail`). `incomplete` points at the
 * not-checked list only when the page draws one, and `failed` reads one way
 * when the records are still shown and another when the page refuses them.
 */
export const VERIFICATION_BANNER_LINES = Object.freeze({
  checking: "Checking…",
  verified: "✓ Unchanged since it was sealed",
  // A well-formed empty-history Bundle: drawn as incomplete, but nothing is
  // missing from it, so it does not take the incomplete line.
  noHistory: "No history: this log holds no records",
  incomplete:
    'None of the bundle\'s checks failed, but some were not run: see "Not checked on this page" below',
  incompleteNoList: "None of the bundle's checks failed, but some were not run",
  // A bundle whose own checks all passed is still incomplete while no outside
  // witness has vouched for the log: one statement, never a green tick or
  // "Unchanged since it was sealed" standing alone (section 6.2). It is shown
  // only when the file carries no witness receipt; a stub is none, because it
  // never reached a witness. It is two sentences and, unlike the other lines,
  // ends with a full stop.
  noWitness:
    "Not checked here: an outside witness. This file carries no witness receipt.",
  witnessUnchecked:
    "A witness receipt came with this log, but this page could not check it",
  witnessPartial: "An outside witness has vouched for only part of this log",
  // This library never selects this line: it cannot know it holds. A host
  // does, on an owner's page whose own verifier checked the witness answer
  // that the page itself did not check.
  witnessCheckedByVerifier:
    "A witness vouched for this log; your verifier checked it, not this page",
  failed: "✗ A check failed: do not rely on this page",
  refused: "✗ This file did not verify: do not rely on it",
  unable: "Couldn't check this page here: check it with a full verifier",
} as const);

/** The words a page says when this viewer cannot verify the bundle at all. */
export const UNABLE_TO_VERIFY_LINES = {
  banner: VERIFICATION_BANNER_LINES.unable,
  reason:
    "This viewer cannot compute the SHA-256 digests the checks need, so nothing was checked and no records are shown. This is not a failed check: the file may well be valid.",
  command: "To check this file, run:",
  noCommand:
    "To check this file, open it from a secure (https) page, or check it with a verifier outside this viewer.",
} as const;

/** The refusal line after the banner of a bundle the page refuses (contract I1). */
export const UNVERIFIED_BUNDLE_REFUSAL =
  "Its records are not shown. How this page was checked, below, lists which checks failed.";

/** The refusal when the page cannot check the Bundle, and nothing failed. */
export const UNCHECKED_BUNDLE_REFUSAL =
  "This page cannot check this file here. Its records, rows and payloads are not shown.";

const recordsWord = (count: number): string =>
  `${count} ${count === 1 ? "record" : "records"}`;

// A JSON object's members, or none.
const fields = (value: unknown): Record<string, unknown> => object(value) ?? {};

// checkpointed-local-log's `EARLIER_FORM_SENTENCE`, spelled out because a
// release without that form does not export it.
const EARLIER_FORM_SENTENCE =
  "This checkpoint is in the earlier form of draft -01. Its signature, its claims and any consistency proof it carries are valid, but it is not verified under the current checkpoint format.";

// What a reader is told about a checkpoint of a later form. It says what the
// checkpoint states, never that the checkpoint is newer.
const LATER_FORM_SENTENCE =
  "This checkpoint says it's in a form this program doesn't know, so I couldn't check it. A newer version may be able to.";

const isLaterFormFinding = (finding: string): boolean =>
  finding === "checkpoint_later_form";

/** The page's verdict: the strict verifier's, in lower case. */
export type BannerVerdict = "valid" | "incomplete" | "invalid";
/** What became of the checkpoint signature on this page. */
export type BannerCheckpoint =
  | "verified"
  | "earlier-form"
  | "unverified"
  | "invalid"
  | "absent";

interface BannerWords {
  readonly verdict: BannerVerdict;
  readonly checkpoint: BannerCheckpoint;
  /** The details line under the banner, naming each finding; "" for none. */
  readonly detail: string;
}

// Each claim's name in the banner's words.
const CLAIM_WORDS: Readonly<Record<StrictClaimName, string>> = {
  records: "each record's identity",
  signatures: "the records' producer signatures",
  graph_closure: "the graph closure",
  checkpoint: "the signed checkpoint",
  interval_coverage: "interval coverage",
  per_record_membership: "per-record membership",
  disclosures: "the disclosed values",
};

/** The strict verdict refused a checkpoint whose signature holds but whose claims are not in deterministic CBOR order. */
const checkpointOutOfOrder = (
  strict: StrictBundleResult | undefined,
): boolean =>
  strict?.claims.some(
    (entry) =>
      entry.name === "checkpoint" &&
      entry.findings.includes("checkpoint_claims_not_deterministic"),
  ) === true;

/** Only `checkpoint_authentication_invalid`: nothing else, and at least that. */
const onlyAuthenticationInvalid = (findings: readonly string[]): boolean =>
  findings.length > 0 &&
  findings.every((f) => f === "checkpoint_authentication_invalid");

/**
 * A proof claim that failed only because the checkpoint it rests on was
 * refused for its claims order: that finding alone. A proof that failed for
 * its own reason is never hidden by it.
 */
const blockedByOrder = (
  strict: StrictBundleResult | undefined,
  name: "interval_coverage" | "per_record_membership",
): boolean =>
  checkpointOutOfOrder(strict) &&
  onlyAuthenticationInvalid(
    strict?.claims.find((entry) => entry.name === name)?.findings ?? [],
  );

/** The #939 ruling's line for a checkpoint whose signature holds but whose claims are not in deterministic CBOR order. */
const CHECKPOINT_CLAIMS_NOT_DETERMINISTIC =
  "Not valid: the signature holds, but the checkpoint's claims are not in deterministic CBOR order, as the format requires. checkpointed-local-log (Rust) 0.2.0 and earlier wrote this order. Nothing here shows the content was changed after signing.";

// A finding's name, without the record or member it is about.
const findingNames = (findings: readonly string[]): string[] => [
  ...new Set(findings.map((finding) => finding.split(":", 1)[0]!)),
];

// What the page did not check for a claim that did not fail, naming the
// verifier's finding so a reader can match it to a full verifier's report.
// A claim whose only findings are `checkpoint_unverified` and
// `checkpoint_later_form` is left to the checkpoint sentences.
// Names each field whose value was not compared, why, and the finding.
function notComparedSentence(
  disclosures: BundleVerificationResult["disclosures"],
): string {
  const found = disclosures.filter((d) => d.status === "disclosure_unchecked");
  if (found.length === 0) return "";
  const named = found
    .slice(0, 3)
    .map(
      (d) =>
        `the disclosed ${d.member} of record ${d.capsuleId.slice(0, 12)}…, which the record seals in a form this reader does not know (\`${d.mark ?? ""}\`)`,
    );
  if (found.length > named.length)
    named.push(`${found.length - named.length} more`);
  return `This page did not check ${named.join("; ")} (disclosure_unchecked).`;
}

function notShownWords(
  claim: StrictClaim,
  strictRecords: readonly StrictRecordResult[],
): string {
  const records = strictRecords.length;
  const names = findingNames(claim.findings);
  // Named by its own sentence, whatever the verdict.
  if (claim.name === "disclosures") return "";
  if (claim.name === "checkpoint" && names.some(isLaterFormFinding)) return "";
  if (claim.name === "checkpoint")
    return names.includes("checkpoint_signature_absent")
      ? "the checkpoint signature, because the checkpoint is not signed (checkpoint_signature_absent)"
      : `the checkpoint signature, which this page cannot check (${names.join(", ")})`;
  if (claim.name === "signatures") {
    const named = (name: string): string[] =>
      claim.findings
        .filter((finding) => finding.split(":", 1)[0] === name)
        .map((finding) => finding.slice(name.length + 1));
    const parts: string[] = [];
    // An ML-DSA record whose key no candidate resolves: its signature could
    // not be checked (AAC -07 Key discovery). Name the key its envelope's kid
    // names, which key_id may name in the other thumbprint hash.
    const unchecked = new Set(named("producer_signature_unchecked"));
    const graded = strictRecords.filter((record) =>
      unchecked.has(record.capsuleId),
    );
    // Only a record whose key no candidate resolved carries `kid`; the others
    // were not checked because this runtime has no ML-DSA verifier.
    const unresolved = graded.filter((record) => record.kid !== undefined);
    if (unresolved.length > 0) {
      // Each distinct kid once; past two, a count, since each is 64 or 96
      // hex characters.
      const distinct = [...new Set(unresolved.map((record) => record.kid))];
      const kids =
        distinct.length > 2
          ? `${distinct.slice(0, 2).join(", ")} and ${distinct.length - 2} more`
          : distinct.join(", ");
      parts.push(
        unresolved.length === 1
          ? `the producer signature of 1 of ${recordsWord(records)}, because the key its envelope names (kid ${kids}) was not given to this page (producer_signature_unchecked)`
          : `the producer signatures of ${unresolved.length} of ${recordsWord(records)}, because the keys their envelopes name (kid ${kids}) were not given to this page (producer_signature_unchecked)`,
      );
    }
    const noVerifier = unchecked.size - unresolved.length;
    if (noVerifier > 0)
      parts.push(
        noVerifier === 1
          ? `the producer signature of 1 of ${recordsWord(records)}, because this browser cannot check ML-DSA signatures (producer_signature_unchecked)`
          : `the producer signatures of ${noVerifier} of ${recordsWord(records)}, because this browser cannot check ML-DSA signatures (producer_signature_unchecked)`,
      );
    const unsigned = named("producer_signature_unclaimed").length;
    if (unsigned > 0)
      parts.push(
        unsigned === records
          ? "any record's producer signature, because no record is signed (producer_signature_unclaimed)"
          : `the producer signature of ${unsigned} of ${recordsWord(records)}, because ${unsigned === 1 ? "that record is" : "those records are"} not signed (producer_signature_unclaimed)`,
      );
    return parts.join("; ");
  }
  const rest = names.filter(
    (name) => name !== "checkpoint_unverified" && !isLaterFormFinding(name),
  );
  if (names.length > 0 && rest.length === 0) return "";
  const words = CLAIM_WORDS[claim.name];
  return rest.length > 0 ? `${words} (${rest.join(", ")})` : words;
}

/**
 * The banner's verdict, checkpoint state and details line, from the strict
 * result alone (the full verifier's three outcomes). The banner's own line
 * is fixed per state (VERIFICATION_BANNER_LINES); this details line names
 * what was not checked or what failed, with the verifier's finding names.
 * When interval coverage or per-record membership carries
 * `checkpoint_unverified`, it says they are relative to a producer-asserted
 * checkpoint (Evidence Bundle, completeness). Without a strict result (no
 * Ed25519 here) no signature was checked, so a bundle whose rows render is
 * at most `incomplete`. A refused bundle is `invalid`, and its details line
 * names every strict check that failed; without one there is no details line.
 * The refusal follows the banner.
 */
function bannerWords(
  bundle: unknown,
  verification: BundleVerificationResult,
  strict: StrictBundleResult | undefined,
  rendered: boolean,
  coverage: { uncheckpointed: number; total: number },
): BannerWords {
  const claim = (name: StrictClaimName): StrictClaim | undefined =>
    strict?.claims.find((entry) => entry.name === name);
  const checkpointClaim = claim("checkpoint");
  const cose = fields(fields(bundle).checkpoint).cose;
  // The page's own checks reject a `cose` that is present but unusable
  // (`null` included), whatever the strict claim calls it.
  const rejected = [
    verification.intervalCoverage,
    verification.perRecordMembership,
    // An empty history's form check is where a null `cose` is refused.
    verification.graphClosure,
  ].some((entry) =>
    entry.findings.includes("checkpoint_authentication_invalid"),
  );
  // With no strict result, the page's own checks may still have
  // authenticated a signed checkpoint (CLL needs no WebCrypto): the
  // proofs over it then carry no `checkpoint_unverified`.
  const plainAuthenticated =
    typeof cose === "string" &&
    cose !== "" &&
    verification.intervalCoverage.status === "pass" &&
    [verification.intervalCoverage, verification.perRecordMembership].every(
      (entry) => !entry.findings.includes("checkpoint_unverified"),
    );
  // An empty history has no proof claim to read the checkpoint from: the
  // plain result keeps the checkpoint claim itself.
  const stated = checkpointClaim ?? verification.historyCheckpoint;
  const read: BannerCheckpoint = rejected
    ? "invalid"
    : stated === undefined
      ? cose === undefined || cose === null
        ? "absent"
        : plainAuthenticated
          ? "verified"
          : "unverified"
      : stated.status === "pass"
        ? "verified"
        : stated.status === "fail"
          ? "invalid"
          : stated.findings.includes("checkpoint_signature_absent")
            ? "absent"
            : "unverified";
  // A checkpoint in the draft -01 form is never shown as "verified": it is
  // named, with cll's sentence for it.
  const earlierForm =
    read === "verified" &&
    [
      stated,
      verification.intervalCoverage,
      verification.perRecordMembership,
    ].some((entry) => entry?.findings.includes("checkpoint_earlier_form"));
  const checkpoint: BannerCheckpoint = earlierForm ? "earlier-form" : read;
  const failedCoverage = Object.entries(verification.categoryCoverage ?? {})
    .filter(([, status]) => status === "FAIL")
    .map(([name]) => name);
  const coverageSentence = `the category coverage does not hold (category_coverage: ${failedCoverage.join(", ")})`;
  const notCompared = notComparedSentence(verification.disclosures);
  if (!rendered && (strict?.refusals.length ?? 0) === 0)
    return {
      verdict: "invalid",
      checkpoint,
      detail: [
        strict === undefined && failedCoverage.length > 0
          ? `What failed: ${coverageSentence}.`
          : "",
        notCompared,
      ]
        .filter((sentence) => sentence !== "")
        .join(" "),
    };
  const uncheckpointed = `${coverage.uncheckpointed} of ${recordsWord(coverage.total)} are uncheckpointed (bound to no log position), so per-record membership fails.`;
  const notYet = `${coverage.uncheckpointed} of ${recordsWord(coverage.total)} ${coverage.uncheckpointed === 1 ? "is" : "are"} sealed, not yet checkpointed (bound to no log position).`;
  const sentences: string[] = [];
  let verdict: BannerVerdict;
  if (strict === undefined) {
    // No Ed25519, so no strict verdict. A record with no membership entry
    // is not yet checkpointed, as the strict reading has it; any other
    // record the page's own membership check left unbound has failed it.
    const pending = notYetCheckpointedHere(bundle, verification);
    if (coverage.uncheckpointed > 0 && !pending) {
      verdict = "invalid";
      sentences.push(uncheckpointed);
    } else {
      verdict = "incomplete";
      if (pending) sentences.push(notYet);
      const records = fields(bundle).records;
      const carried = [
        ...(checkpoint === "absent" ||
        checkpoint === "verified" ||
        checkpoint === "earlier-form"
          ? []
          : ["the checkpoint signature"]),
        ...(Array.isArray(records) &&
        records.some((record) => typeof fields(record).signature === "string")
          ? ["the records' producer signatures"]
          : []),
      ];
      sentences.push(
        carried.length > 0
          ? `This page cannot check signatures, so ${carried.join(" and ")} could not be checked.`
          : checkpoint === "verified" || checkpoint === "earlier-form"
            ? "No record is signed."
            : "Neither the checkpoint nor any record is signed.",
      );
    }
  } else {
    const pending = notYetCheckpointed(strict);
    verdict = pending
      ? "incomplete"
      : (strict.verdict.toLowerCase() as BannerVerdict);
    if (verdict === "incomplete") {
      if (pending) sentences.push(notYet);
      const notChecked = strict.claims
        // The draft -01 label is not something left unchecked: its own
        // sentence says it.
        .map((entry) => ({
          ...entry,
          findings: entry.findings.filter(
            (f) => f !== "checkpoint_earlier_form",
          ),
        }))
        .filter((entry) => entry.status !== "pass" || entry.findings.length > 0)
        // Named by the sentence above.
        .filter((entry) => !(pending && entry.status === "fail"))
        .map((entry) => notShownWords(entry, strict.records))
        .filter((words) => words !== "");
      // With nothing to name, the banner's own line says it all.
      if (notChecked.length > 0)
        sentences.push(`This page did not check ${notChecked.join("; ")}.`);
    } else if (verdict === "invalid") {
      // The page refuses the records: say every check that failed.
      const failed = strict.claims.filter((entry) => entry.status === "fail");
      // A signed checkpoint out of key order: the signature holds, so the
      // reader is told it is the encoding, never "tampered", "malformed" or
      // "signature failed" (the #939 ruling). The
      // proof claims that rest on it say nothing more.
      const oldOrder = failed.some(
        (entry) =>
          entry.name === "checkpoint" &&
          entry.findings.includes("checkpoint_claims_not_deterministic"),
      );
      const named = failed
        .filter(
          (entry) =>
            !oldOrder ||
            (entry.name !== "checkpoint" &&
              !(
                (entry.name === "interval_coverage" ||
                  entry.name === "per_record_membership") &&
                onlyAuthenticationInvalid(entry.findings)
              )),
        )
        .map((entry) => {
          const invalid = entry.findings.filter((f) =>
            f.startsWith("producer_signature_invalid:"),
          ).length;
          // A count, as the uncheckpointed line gives one: never "the
          // records' signatures" when only some failed.
          if (entry.name === "signatures" && invalid > 0)
            return coverage.total === 1
              ? "the record's producer signature does not verify (producer_signature_invalid)"
              : `${invalid} of ${coverage.total} records' producer signatures do not verify (producer_signature_invalid)`;
          // What went wrong with the checkpoint, not only which object.
          if (entry.name === "checkpoint") {
            const names = findingNames(entry.findings);
            const words = [
              ...(names.includes("checkpoint_field_mismatch")
                ? [
                    // With no key, nothing was compared with the signature:
                    // only the two stated log_ids with each other.
                    strict.checkpointUncovered === true
                      ? "the checkpoint's log_id and the completeness certificate's must both be strings and equal (checkpoint_field_mismatch)"
                      : "the checkpoint's fields do not match its signature (checkpoint_field_mismatch)",
                  ]
                : []),
              ...(names.includes("checkpoint_field_missing")
                ? [
                    "the checkpoint is missing fields its signature covers (checkpoint_field_missing)",
                  ]
                : []),
            ];
            if (words.length > 0) return words.join("; ");
          }
          const findings = entry.findings.filter(
            (f) => !f.startsWith("disclosure_unchecked:"),
          );
          return `${CLAIM_WORDS[entry.name]} (${findingNames(findings).join(", ")})`;
        });
      // Only the receipts that failed, counted; one not checked is not a
      // failure.
      if (strict.witnesses?.status === "fail") {
        const carried = fields(fields(bundle).checkpoint).witnesses;
        const total = Array.isArray(carried) ? carried.length : 0;
        const count = (prefix: string): number =>
          strict.witnesses!.findings.filter((f) => f.startsWith(prefix)).length;
        // The same count form as the records: "1 of 3 … are".
        const receipts = (n: number, plural: string, single: string) =>
          total === 1
            ? `the witness receipt ${single}`
            : `${n} of ${total} witness receipts ${plural}`;
        const malformed = count("witness_receipt_malformed:"),
          invalid = count("witness_receipt_invalid:");
        if (malformed > 0)
          named.push(
            `${receipts(malformed, "are malformed", "is malformed")} (witness_receipt_malformed)`,
          );
        if (invalid > 0)
          named.push(
            `${receipts(invalid, "do not verify", "does not verify")} (witness_receipt_invalid)`,
          );
      }
      const parent = strict.parentWitness;
      // A broken link, or a receipt over the parent checkpoint that is
      // malformed or does not verify: the two read differently.
      if (parent?.status === "fail") {
        const links = parent.findings.filter((f) =>
          f.startsWith("parent_witness_"),
        );
        named.push(
          links.length > 0
            ? `the chain to the parent log's witnessed checkpoint does not hold (${findingNames(links).join(", ")})`
            : `the witness receipt over the parent log's checkpoint is malformed or does not verify (${findingNames(parent.findings).join(", ")})`,
        );
      }
      if (strict.refusals.includes("category_coverage"))
        named.push(coverageSentence);
      if (oldOrder) sentences.push(CHECKPOINT_CLAIMS_NOT_DETERMINISTIC);
      if (named.length > 0 || !oldOrder)
        sentences.push(`What failed: ${named.join("; ")}.`);
    }
  }
  // Beside any verdict, name each value that was not compared.
  if (notCompared !== "") sentences.push(notCompared);
  // The proof claims as this page read them: the strict ones, or the plain
  // ones where no strict verdict was reached.
  const proofs: readonly (readonly [
    StrictClaimName,
    ClaimResult | undefined,
  ])[] =
    strict === undefined
      ? [
          ["interval_coverage", verification.intervalCoverage],
          ["per_record_membership", verification.perRecordMembership],
        ]
      : [
          ["interval_coverage", claim("interval_coverage")],
          ["per_record_membership", claim("per_record_membership")],
        ];
  const unanchored = proofs.filter(
    ([, entry]) =>
      entry !== undefined &&
      entry.status !== "fail" &&
      entry.findings.includes("checkpoint_unverified"),
  );
  // A checkpoint that failed is named above; nothing rests on it.
  if (unanchored.length > 0 && checkpoint !== "invalid") {
    const names = unanchored.map(([name]) => CLAIM_WORDS[name]).join(" and ");
    sentences.push(
      `${names[0]!.toUpperCase()}${names.slice(1)} ${unanchored.length === 1 ? "is" : "are"} checkpoint_unverified: relative to a producer-asserted checkpoint ${checkpoint === "absent" ? "that is not signed" : "this page could not authenticate"}.`,
    );
  }
  if (earlierForm) sentences.push(EARLIER_FORM_SENTENCE);
  // Said even when something else failed; that is named above.
  if (
    [
      stated,
      verification.intervalCoverage,
      verification.perRecordMembership,
    ].some((entry) => entry?.findings.some(isLaterFormFinding))
  )
    sentences.push(LATER_FORM_SENTENCE);
  return { verdict, checkpoint, detail: sentences.join(" ") };
}

/**
 * The banner a page draws for one verification run (presentation contract
 * section 6.2), once the checks have finished: its state, its fixed line,
 * the strict verdict, what became of the checkpoint signature and the
 * details line naming the findings. It is computed from the verification
 * result alone, so every viewer states AAC's verdict in the same words and
 * none computes a verdict of its own. `checking` and `unable` are drawn
 * before or instead of a result, from VERIFICATION_BANNER_LINES.
 */
/**
 * What an outside witness has done for the log, from the verification
 * result alone: `vouched` when a witness receipt over the signed checkpoint
 * verified here, or a parent log's witnessed checkpoint covers every entry;
 * `partial` when that parent coverage reaches only some entries; `unchecked`
 * when a (non-stub) receipt is carried but none verified on this page; `none`
 * otherwise.
 */
export type WitnessStanding =
  | { readonly kind: "vouched" | "unchecked" | "none" }
  | {
      readonly kind: "partial";
      readonly entries: number;
      readonly of: number;
    };

function carriedReceipt(entry: unknown): boolean {
  const record = fields(entry);
  return Object.keys(record).length > 0 && record.is_stub !== true;
}

export function witnessStanding(
  bundle: unknown,
  strict: StrictBundleResult | undefined,
): WitnessStanding {
  if (strict?.witnesses?.status === "pass") return { kind: "vouched" };
  const parent = parentWitnessEntry(strict);
  if (parent !== undefined)
    return parent.whole
      ? { kind: "vouched" }
      : { kind: "partial", entries: parent.entries, of: parent.of };
  const top = fields(bundle);
  const stated = fields(top.checkpoint).witnesses;
  // What the file carries, not what verified: a stub never reached a
  // witness, and a parent log's receipts are read from its extension even
  // when the strict result holds none (the child checkpoint did not verify).
  const parentStated = fields(
    fields(fields(top.extensions)["parent-log-witness/v1"]).parent,
  ).witnesses;
  const carried =
    (Array.isArray(stated) && stated.some(carriedReceipt)) ||
    receipts(top.receipts).length > 0 ||
    (Array.isArray(parentStated) && parentStated.some(carriedReceipt));
  return { kind: carried ? "unchecked" : "none" };
}

function witnessSentence(standing: WitnessStanding): string {
  switch (standing.kind) {
    case "none":
      return "No witness receipt covers this log's checkpoint, so only its producer vouches for it.";
    case "unchecked":
      return "A witness receipt is carried, but none verified on this page, so no outside witness is confirmed.";
    case "partial":
      return `The witnessed checkpoint covers ${standing.entries} of ${standing.of} log entries, not the whole log.`;
    case "vouched":
      return "";
  }
}

export interface VerificationBanner {
  readonly state: Exclude<VerifyState, "checking" | "unable">;
  /** The banner's line: the core's fixed text for the state. */
  readonly line: string;
  readonly verdict: BannerVerdict;
  readonly checkpoint: BannerCheckpoint;
  /** The details line under the banner (`data-banner-detail`); "" for none. */
  readonly detail: string;
  /** Records bound to no log position. */
  readonly uncheckpointed: number;
  /**
   * The refusal line after the banner when the page refuses the records
   * (contract section 8, I1). When it is present the records MUST NOT be
   * shown; when it is absent the checks allow them (section 6.2's "Records
   * shown"), though a presentation refusal can still withhold them.
   */
  readonly refusal?: string;
}

/**
 * The banner of a well-formed empty-history Bundle (Evidence Bundle,
 * "Empty-History Bundles"): no history, with the signed checkpoint's time
 * only when that checkpoint verified here. It is never a failure, and its
 * line never suggests that evidence is missing.
 */
function noHistoryBanner(
  verification: BundleVerificationResult,
  checkpoint: BannerCheckpoint,
  standing: WitnessStanding,
): VerificationBanner {
  const since = verification.history?.since ?? null;
  const dated =
    since !== null
      ? [
          `No history as of ${since}, the time its signed checkpoint states.`,
          witnessSentence(standing),
        ]
          .filter((x) => x)
          .join(" ")
      : checkpoint === "absent"
        ? "This Bundle carries no signed checkpoint, so no date is given."
        : verification.historyCheckpoint?.findings.some(isLaterFormFinding)
          ? `${LATER_FORM_SENTENCE} So no date is given.`
          : "This page could not check its checkpoint signature, so no date is given.";
  // A date from a checkpoint in the draft -01 form is shown with its sentence.
  const detail =
    checkpoint === "earlier-form" ? `${dated} ${EARLIER_FORM_SENTENCE}` : dated;
  return {
    state: "incomplete",
    line: VERIFICATION_BANNER_LINES.noHistory,
    verdict: "incomplete",
    checkpoint,
    detail,
    uncheckpointed: 0,
  };
}

/**
 * The banner for a verified bundle context. `stamps` is the countersignature
 * classification the page draws, the same one it gives
 * `verificationCheckLists`: it can add a not-checked list, and the
 * incomplete line points at that list only when the page draws one. It is
 * required so that a viewer cannot leave it out by mistake.
 */
export function verificationBanner(
  context: VerifiedBundleContext,
  stamps: readonly CountersignatureStamp[],
): VerificationBanner {
  const { bundle, verification, strict } = context;
  const rendered = bundleDrawable(verification);
  // Held back only because this page cannot check the selection: not failed.
  const heldBack =
    !rendered &&
    verification.perRecordMembership.findings.includes(
      SELECTION_NOT_CHECKED_HERE,
    ) &&
    bundleVerified(
      overStatedCheckpoint({
        ...verification,
        perRecordMembership: { status: "pass", findings: [] },
      }),
    );
  const records = fields(bundle).records;
  const coverage = {
    uncheckpointed: unboundRecordIds(verification).length,
    total: Array.isArray(records) ? records.length : 0,
  };
  const words = bannerWords(bundle, verification, strict, rendered, coverage);
  const standing = witnessStanding(bundle, strict);
  const witnessed = standing.kind === "vouched";
  if (showsNoHistory(verification))
    return noHistoryBanner(verification, words.checkpoint, standing);
  // The strict verdict stays `valid`; only the display state follows the
  // witness, so a `valid` log nobody outside vouches for is incomplete.
  const state = heldBack
    ? "incomplete"
    : !rendered
      ? "failed"
      : words.verdict === "valid"
        ? witnessed
          ? "verified"
          : "incomplete"
        : words.verdict === "incomplete"
          ? "incomplete"
          : "failed";
  const witnessLine =
    standing.kind === "partial"
      ? VERIFICATION_BANNER_LINES.witnessPartial
      : standing.kind === "unchecked"
        ? VERIFICATION_BANNER_LINES.witnessUnchecked
        : VERIFICATION_BANNER_LINES.noWitness;
  // One statement: the witness sentence joins the details line for any
  // incomplete page, and replaces the generic line when the bundle's own
  // checks all passed.
  const detail =
    rendered && state === "incomplete" && !witnessed
      ? [words.detail, witnessSentence(standing)].filter((x) => x).join(" ")
      : words.detail;
  // The page's lists also read `citedSigners`, which depends on the module,
  // but that adds only to the checked list, never to the not-checked one.
  const notCheckedListDrawn =
    verificationCheckLists(bundle, verification, {
      stamps,
      ...(strict === undefined ? {} : { strict }),
    }).notChecked.length > 0;
  return {
    state,
    line: heldBack
      ? VERIFICATION_BANNER_LINES.unable
      : !rendered
        ? VERIFICATION_BANNER_LINES.refused
        : state === "incomplete" && words.verdict === "valid"
          ? witnessLine
          : state === "incomplete" && !notCheckedListDrawn
            ? VERIFICATION_BANNER_LINES.incompleteNoList
            : VERIFICATION_BANNER_LINES[state],
    verdict: heldBack ? "incomplete" : words.verdict,
    checkpoint: words.checkpoint,
    detail,
    uncheckpointed: coverage.uncheckpointed,
    ...(rendered
      ? {}
      : {
          refusal: heldBack
            ? UNCHECKED_BUNDLE_REFUSAL
            : UNVERIFIED_BUNDLE_REFUSAL,
        }),
  };
}

export const CHECKED_ON_THIS_PAGE = "Checked on this page";
export const FAILED_ON_THIS_PAGE = "Failed on this page";
export const NOT_CHECKED_ON_THIS_PAGE = "Not checked on this page";
/** Drawn after the not-checked list; it names no product or command. */
export const FULL_VERIFIER_LINE =
  "To run these checks, verify the bundle with a full verifier.";
/** Drawn after the lists, whatever they hold. */
export const CHECKS_SCOPE_LINE =
  "None of these checks says who produced the records, or that this file is the most recent copy.";

/**
 * One line per check, worded so it reads true under each heading: it names
 * what was checked, never the outcome. A check this page did not run is
 * never called verified.
 */
export const VERIFICATION_CHECK_WORDS: Readonly<
  Record<VerificationCheckId, string>
> = Object.freeze({
  "record-digests":
    "Each record's contents against the capsule ID it was sealed with.",
  "record-rules":
    "Each record's required fields, effects, verdict, chain parent and assurance claims.",
  closure:
    "That every record the root cites, to the stated depth, is in this file or listed as missing.",
  range:
    "That no record is missing from the stretch of the log this file covers.",
  membership: "That each record bound to a log position sits at that position.",
  "checkpoint-signature":
    "The signature on the log's checkpoint, and the fields it signs.",
  disclosures:
    "Each disclosed value against the digest its record committed to.",
  // A countersignature sits outside the bundle digest, so its outcome never
  // changes the banner's state (presentation contract section 6.2). The line
  // says so, so a failed one under a verified banner is not read as a
  // second verdict.
  countersignatures:
    "Each countersignature's signature, over this bundle's digest, under the key it names. Checking a countersignature is not one of the bundle's own checks, so its result never changes the bundle's verdict.",
  composed:
    "Each bundle this file composes, and the digest over the composition.",
  "cited-signers":
    "The producer signature on the records this page cites as signers, each marked beside it as verified or not. Not the signature on every record.",
  "producer-signatures": "The producer signature on every record.",
  "witness-receipts": "Each witness receipt this file carries.",
  "parent-log-witness":
    "The chain from this file's log to another log whose checkpoint a witness signed, and that witness's receipt.",
  "countersignature-types":
    "A countersignature of a type this page does not check.",
  "countersignature-receipts": "The receipt carried with a countersignature.",
});

/**
 * The name a full verifier's report uses for each check, drawn under its
 * line so a reader can match the two; the line itself stays in plain words.
 */
export const VERIFICATION_CHECK_TECHNICAL_NAMES: Readonly<
  Record<VerificationCheckId, string>
> = Object.freeze({
  "record-digests": "capsule ID matches contents",
  "record-rules":
    "required fields, effect consistency, verdict conflict, chain parent, assurance claims",
  closure: "graph closure",
  range: "interval coverage",
  membership: "per-record membership",
  "checkpoint-signature": "checkpoint signature (checkpoint.cose)",
  disclosures: "disclosure digests",
  countersignatures: "countersignature signatures",
  composed: "composed bundles (composed/v1)",
  "cited-signers": "cited producer signatures",
  "producer-signatures": "producer signatures",
  "witness-receipts": "witness receipts",
  "parent-log-witness": "parent-log witness (parent-log-witness/v1)",
  "countersignature-types": "countersignature types",
  "countersignature-receipts": "countersignature receipts",
});

/** Added to the checkpoint line when the claims resting on it passed without it. */
export const CHECKPOINT_NOT_CHECKED_NOTE =
  "This page could not check it, so the range and membership checks rest on a checkpoint the producer asserted.";

/** {@link CHECKPOINT_NOT_CHECKED_NOTE} for a Bundle with no range check. */
export const CHECKPOINT_NOT_CHECKED_SELECTION_NOTE =
  "This page could not check it, so the membership check rests on a checkpoint the producer asserted.";

/** One note per source; where both occur, each names its records. */
function recordKeyNotes(
  sources: NonNullable<VerificationCheckLists["recordKeySources"]>,
): string[] {
  const used = (["caller", "bundle"] as const).filter((source) =>
    sources.some((entry) => entry.source === source),
  );
  return used.map((source) =>
    used.length === 1
      ? RECORD_KEY_SOURCE_NOTES[source]
      : `${RECORD_KEY_SOURCE_NOTES[source]} Records: ${sources
          .filter((entry) => entry.source === source)
          .map((entry) => entry.capsuleId)
          .join(", ")}.`,
  );
}

/** The words a list item shows for `id` under `list`. */
export function verificationCheckWords(
  id: VerificationCheckId,
  list: keyof Omit<
    VerificationCheckLists,
    "passedWithoutCheckpoint" | "recordKeySources"
  >,
  lists: VerificationCheckLists,
): string {
  const words = VERIFICATION_CHECK_WORDS[id];
  if (id === "producer-signatures" && lists.recordKeySources)
    return [words, ...recordKeyNotes(lists.recordKeySources)].join(" ");
  return id === "checkpoint-signature" &&
    list === "notChecked" &&
    lists.passedWithoutCheckpoint
    ? `${words} ${lists.page.includes("range") ? CHECKPOINT_NOT_CHECKED_NOTE : CHECKPOINT_NOT_CHECKED_SELECTION_NOTE}`
    : words;
}

// Findings that say the completeness evaluation stopped before it reached
// the checkpoint signature, so neither it nor the memberships ran.
const STOPPED_BEFORE_CHECKPOINT = new Set([
  "bundle_malformed",
  "completeness_certificate_invalid",
  "leaf_format_invalid",
  "range_proof_invalid",
]);

/**
 * Derive the page's check lists from its own results. Nothing here reads a
 * bundle claim as a result: the bundle is read only for what it carries
 * (a checkpoint signature, record signatures, witness receipts), which
 * decides whether a check is called for at all.
 */
export function verificationCheckLists(
  bundle: unknown,
  verified: BundleVerificationResult,
  inputs: CheckListInputs = {},
): VerificationCheckLists {
  const top = object(bundle) ?? {};
  // The lists say what ran: a proof over an unchecked checkpoint did run,
  // and the checkpoint signature is listed as not checked beside it.
  verified = overStatedCheckpoint(verified);
  const outcome = new Map<
    VerificationCheckId,
    "page" | "failed" | "notChecked"
  >();
  const ran = (id: VerificationCheckId, passed: boolean): void => {
    outcome.set(id, passed ? "page" : "failed");
  };

  // Class 1, per record.
  if (Object.keys(verified.capsuleResults).length > 0) {
    ran(
      "record-digests",
      capsuleGroupStatus(verified.capsuleResults, [2]) === "pass",
    );
    ran(
      "record-rules",
      capsuleGroupStatus(verified.capsuleResults, [1, 3, 4, 5, 6, 7, 8]) ===
        "pass",
    );
  }
  // The graph closure always runs; a declared-incomplete bundle passes it
  // with its missing records listed.
  ran("closure", verified.graphClosure.status !== "fail");

  // Range, membership and the checkpoint signature run only when the bundle
  // carries a completeness certificate and a checkpoint.
  const signed =
    typeof object(top.checkpoint)?.cose === "string" &&
    object(top.checkpoint)!.cose !== "";
  // Proofs over a checkpoint with no signature ran, and are listed by how
  // they went.
  const proofs =
    object(top.checkpoint) !== undefined &&
    !Object.hasOwn(object(top.checkpoint)!, "cose")
      ? overStatedCheckpoint(verified)
      : verified;
  const range = proofs.intervalCoverage;
  let passedWithoutCheckpoint = false;
  if (range.status !== "withheld") {
    const stopped = range.findings.some((f) =>
      STOPPED_BEFORE_CHECKPOINT.has(f),
    );
    const checkpointInvalid = range.findings.includes(
      "checkpoint_authentication_invalid",
    );
    ran("range", !stopped || range.status === "pass");
    if (stopped || checkpointInvalid) {
      outcome.set("membership", "notChecked");
    } else if (proofs.perRecordMembership.status === "withheld") {
      // A leaf type this verifier does not know: not established, not failed.
      outcome.set("membership", "notChecked");
    } else {
      // A record bound to no log position fails per-record membership: the
      // rows still render, but the page's verdict calls it a failure.
      ran(
        "membership",
        coverageStatement(proofs).status === "established" &&
          unboundRecordIds(verified).length === 0,
      );
    }
    if (checkpointInvalid) outcome.set("checkpoint-signature", "failed");
    else if (signed) {
      const unchecked = [range, verified.perRecordMembership].some((claim) =>
        claim.findings.includes("checkpoint_unverified"),
      );
      if (stopped || unchecked) {
        outcome.set("checkpoint-signature", "notChecked");
        passedWithoutCheckpoint = !stopped && range.status === "pass";
      } else outcome.set("checkpoint-signature", "page");
    }
  } else if (isProducerSelection(verified)) {
    // A producer selection (bundle.ts readSelection): no interval to check;
    // each record's own inclusion proof, read against the signed
    // checkpoint, unless that checkpoint could not be authenticated here.
    const membership = proofs.perRecordMembership;
    if (membership.status === "withheld")
      outcome.set("membership", "notChecked");
    else ran("membership", membership.status === "pass");
    if (signed && membership.findings.includes("checkpoint_unverified")) {
      outcome.set("checkpoint-signature", "notChecked");
      passedWithoutCheckpoint = membership.status === "pass";
    }
  }

  // An empty history has no proofs; its checkpoint is checked on its own.
  const history = verified.historyCheckpoint;
  if (history?.status === "pass") ran("checkpoint-signature", true);
  else if (history?.status === "fail") ran("checkpoint-signature", false);
  else if (history !== undefined && signed)
    outcome.set("checkpoint-signature", "notChecked");

  const disclosed = verified.disclosures.filter((d) => d.status !== "withheld");
  if (disclosed.length > 0) {
    // A value under an unknown mark was not checked: the line is never "all
    // checked", and it is not a failure either.
    const compared = disclosed.filter(
      (d) => d.status !== "disclosure_unchecked",
    );
    if (compared.some((d) => d.status !== "disclosure_match"))
      ran("disclosures", false);
    else if (compared.length < disclosed.length)
      outcome.set("disclosures", "notChecked");
    else ran("disclosures", true);
  }

  const stamps = inputs.stamps ?? [];
  const signedStamps = stamps.filter(
    (s) =>
      s.kind === "resolved" ||
      s.kind === "not_independent" ||
      s.kind === "unresolved_signer",
  );
  const invalidStamps = stamps.filter((s) => s.kind === "invalid");
  if (signedStamps.length + invalidStamps.length > 0)
    ran("countersignatures", invalidStamps.length === 0);

  const composed = verified.extensions.flatMap((e) =>
    e.composed === undefined ? [] : [e.composed],
  );
  if (composed.some((c) => c.status === "fail")) ran("composed", false);
  else if (composed.some((c) => c.status === "withheld"))
    outcome.set("composed", "notChecked");
  else if (composed.length > 0) ran("composed", true);

  if (inputs.citedSigners === true) ran("cited-signers", true);

  // Called for by what the bundle carries; this runtime does not run them.
  if (
    Array.isArray(top.records) &&
    top.records.some(
      (record) =>
        typeof object(record)?.signature === "string" &&
        object(record)!.signature !== "",
    )
  )
    outcome.set("producer-signatures", "notChecked");
  if (Array.isArray(top.receipts) && top.receipts.length > 0)
    outcome.set("witness-receipts", "notChecked");
  if (stamps.some((s) => s.kind === "unverified"))
    outcome.set("countersignature-types", "notChecked");
  if (
    signedStamps.some(
      (s) => "statement" in s && s.statement.receipt === "unverified",
    )
  )
    outcome.set("countersignature-receipts", "notChecked");

  // The strict checks ran here: the lists say how the producer signatures,
  // the checkpoint, the proof claims and the witness receipts went, not only
  // that the bundle carries them.
  const strict = inputs.strict;
  if (strict?.kindOk === true) {
    const claim = (name: StrictClaimName) =>
      strict.claims.find((entry) => entry.name === name);
    const signatures = claim("signatures");
    if (signatures?.status === "pass") ran("producer-signatures", true);
    else if (
      signatures?.findings.some((f) =>
        f.startsWith("producer_signature_invalid:"),
      )
    )
      ran("producer-signatures", false);
    const checkpoint = claim("checkpoint");
    if (checkpoint?.status === "pass") ran("checkpoint-signature", true);
    // With no key the checkpoint fails on its stated log_ids alone: no
    // signature was checked, so none is listed as failed.
    else if (strict.checkpointUncovered === true)
      outcome.set("checkpoint-signature", "notChecked");
    else if (checkpoint?.status === "fail") ran("checkpoint-signature", false);
    // A proof claim the strict verdict failed is never listed as checked:
    // records bound to no log position fail per-record membership.
    if (claim("interval_coverage")?.status === "fail") ran("range", false);
    if (notYetCheckpointed(strict)) outcome.set("membership", "notChecked");
    else if (claim("per_record_membership")?.status === "fail")
      ran("membership", false);
    // A signed checkpoint out of key order: its signature holds, so none of
    // the checks that rest on it is listed as failed; the banner says why the
    // Bundle is refused.
    if (checkpointOutOfOrder(strict))
      outcome.set("checkpoint-signature", "notChecked");
    if (blockedByOrder(strict, "interval_coverage"))
      outcome.set("range", "notChecked");
    if (blockedByOrder(strict, "per_record_membership"))
      outcome.set("membership", "notChecked");
    // The receipts in `checkpoint.witnesses`, as the strict verdict read
    // them: checked only when every one verified.
    const witnesses = strict.witnesses;
    if (witnesses?.status === "fail") ran("witness-receipts", false);
    else if (
      witnesses?.status === "pass" &&
      witnesses.receipts.every((r) => r.status === "pass")
    )
      ran("witness-receipts", true);
    else if (
      witnesses !== null &&
      witnesses !== undefined &&
      !witnesses.findings.includes("witness_receipt_absent")
    )
      outcome.set("witness-receipts", "notChecked");
    // The chain through a parent log, when the bundle carries one.
    const parent = strict.parentWitness;
    if (parent?.status === "fail") ran("parent-log-witness", false);
    else if (parent?.status === "pass") ran("parent-log-witness", true);
    else if (parent !== null && parent !== undefined)
      outcome.set("parent-log-witness", "notChecked");
  }

  if (strict === undefined && notYetCheckpointedHere(bundle, verified))
    outcome.set("membership", "notChecked");

  const pick = (which: "page" | "failed" | "notChecked") =>
    VERIFICATION_CHECK_IDS.filter((id) => outcome.get(id) === which);
  const failed = pick("failed");
  const recordKeySources = (strict?.records ?? []).flatMap((record) =>
    record.keySource === undefined
      ? []
      : [{ capsuleId: record.capsuleId, source: record.keySource }],
  );
  return {
    ...(recordKeySources.length > 0 ? { recordKeySources } : {}),
    page: pick("page"),
    failed,
    notChecked: pick("notChecked"),
    // The note says the range and membership checks passed on a checkpoint
    // the producer asserted: true only when the page's own checks
    // (bundleVerified) pass, no check on this page failed and the
    // checkpoint line is in the not-checked list.
    passedWithoutCheckpoint:
      passedWithoutCheckpoint &&
      outcome.get("checkpoint-signature") === "notChecked" &&
      failed.length === 0 &&
      bundleVerified(verified),
  };
}

export const VERIFY_INDEPENDENTLY_LINE =
  "verify at verify.agentactioncapsule.org (a free community service run by Action State Group) or independently with a full verifier";

const FIVE_WORD_RESULT: Readonly<Record<CheckStatus, string>> = Object.freeze({
  pass: "passed with no errors found",
  withheld: "still withheld pending producer disclosure",
  fail: "failed at least one check",
  not_checked: "not checked no evidence supplied",
});

const NO_HISTORY_RESULT = "no history to check here";

function object(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

function capsuleGroupStatus(
  capsuleResults: Readonly<Record<string, VerificationResult>>,
  checks: readonly number[],
): CheckStatus {
  const results = Object.values(capsuleResults);
  if (results.length === 0) return "not_checked";
  const failed = results.some((result) =>
    result.findings.some(
      (finding) =>
        finding.severity === "error" &&
        finding.check !== undefined &&
        checks.includes(finding.check),
    ),
  );
  return failed ? "fail" : "pass";
}

function receiptGradeWord(value: unknown): ReceiptGradeWord | undefined {
  return value === "mmr-verified"
    ? "consistency-verified"
    : value === "countersigned-observed"
      ? "existence-and-time"
      : undefined;
}

function receipts(raw: unknown): ReceiptEntry[] {
  if (!Array.isArray(raw)) return [];
  return raw.flatMap((entry): ReceiptEntry[] => {
    const record = object(entry);
    if (record === undefined) return [];
    const witness = record.witness,
      time = record.time,
      grade = receiptGradeWord(record.grade);
    return typeof witness === "string" &&
      typeof time === "string" &&
      grade !== undefined
      ? [{ witness, grade, time }]
      : [];
  });
}

function parentWitnessEntry(
  strict: StrictBundleResult | undefined,
): ParentWitnessEntry | undefined {
  const parent = strict?.parentWitness;
  if (parent?.status !== "pass" || parent.extent === null) return undefined;
  return {
    entries: parent.extent.entries,
    of: parent.extent.of,
    whole: parent.extent.entries === parent.extent.of,
    receipts: parent.receipts
      .filter((r) => r.status === "pass")
      .map((r) => ({
        witness: r.tsUrl,
        keyId: r.keyId,
        registrationTime: r.registrationTime,
      })),
  };
}

function completenessStatement(
  raw: unknown,
): CompletenessStatement | undefined {
  const record = object(raw);
  if (record === undefined) return undefined;
  return {
    ...(typeof record.closure_depth === "number"
      ? { closureDepth: record.closure_depth }
      : {}),
    ...(typeof record.records_mode === "string"
      ? { recordsMode: record.records_mode }
      : {}),
    ...(typeof record.payloads_mode === "string"
      ? { payloadsMode: record.payloads_mode }
      : {}),
    suppressedFields: Array.isArray(record.suppressed_fields)
      ? record.suppressed_fields.filter(
          (field): field is string => typeof field === "string",
        )
      : [],
  };
}

function summarize(name: string, status: CheckStatus): CheckSummary {
  return { name, status, result: FIVE_WORD_RESULT[status] };
}

/**
 * Build the viewer-owned verification page model from VERIFIED data only:
 * the already-computed BundleVerificationResult (never bundle-supplied
 * markup). Ten named checks: six aggregate the base-profile Capsule checks
 * (numbered 1-8 by verifyClass1) into six groups; four are Bundle-level
 * claims already computed independently by verifyBundle.
 */
export function buildVerificationPageModel(
  bundle: unknown,
  verified: BundleVerificationResult,
  appliedInterpreters?: ReadonlySet<ExtensionInterpreterId>,
  checkInputs: CheckListInputs = {},
): VerificationPageModel {
  const top = object(bundle) ?? {};
  const checkpoint = object(top.checkpoint);
  const checks: CheckSummary[] = [
    summarize(
      "Required fields",
      capsuleGroupStatus(verified.capsuleResults, [1]),
    ),
    summarize(
      "Capsule ID matches contents",
      capsuleGroupStatus(verified.capsuleResults, [2]),
    ),
    summarize(
      "Effect consistency",
      capsuleGroupStatus(verified.capsuleResults, [3, 5]),
    ),
    summarize(
      "Verdict conflict",
      capsuleGroupStatus(verified.capsuleResults, [4]),
    ),
    summarize("Chain parent", capsuleGroupStatus(verified.capsuleResults, [6])),
    summarize(
      "Assurance claims",
      capsuleGroupStatus(verified.capsuleResults, [7, 8]),
    ),
    summarize(
      "Bundle digest",
      verified.bundleDigest === undefined ? "fail" : "pass",
    ),
    summarize("Graph closure", verified.graphClosure.status),
    summarize(
      "Interval coverage",
      blockedByOrder(checkInputs.strict, "interval_coverage")
        ? "not_checked"
        : verified.intervalCoverage.status,
    ),
    summarize(
      "Per-record membership",
      blockedByOrder(checkInputs.strict, "per_record_membership") ||
        notYetCheckpointed(checkInputs.strict) ||
        (checkInputs.strict === undefined &&
          notYetCheckpointedHere(bundle, verified))
        ? "not_checked"
        : verified.perRecordMembership.status,
    ),
  ];
  const coverage = coverageStatement(overStatedCheckpoint(verified));
  const parentWitness = parentWitnessEntry(checkInputs.strict);
  return {
    ...(verified.bundleDigest === undefined
      ? {}
      : { bundleDigest: verified.bundleDigest }),
    ...(typeof checkpoint?.root === "string"
      ? { checkpointRoot: checkpoint.root }
      : {}),
    ...(typeof checkpoint?.mmr_size === "number"
      ? { checkpointSize: checkpoint.mmr_size }
      : {}),
    receipts: receipts(top.receipts),
    selfWitnessed:
      checkpoint !== undefined &&
      receipts(top.receipts).length === 0 &&
      checkInputs.strict?.witnesses?.status !== "pass" &&
      parentWitness === undefined,
    ...(parentWitness === undefined ? {} : { parentWitness }),
    records: recordCoverage(top, verified, coverage),
    uncheckpointedCount: unboundRecordIds(verified).length,
    coverage,
    ...(completenessStatement(top.completeness) === undefined
      ? {}
      : { completeness: completenessStatement(top.completeness)! }),
    // With no record, a check that did not run lacks nothing: say so.
    checks: showsNoHistory(verified)
      ? checks.map((check) =>
          check.status === "not_checked" || check.status === "withheld"
            ? { ...check, result: NO_HISTORY_RESULT }
            : check,
        )
      : checks,
    extensions: extensionRows(verified.extensions, appliedInterpreters),
    checkLists: verificationCheckLists(bundle, verified, checkInputs),
    verifyIndependentlyLine: VERIFY_INDEPENDENTLY_LINE,
  };
}
