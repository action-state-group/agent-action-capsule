import type { MmrRangeProof, MmrTree } from "@action-state-group/cll";
import {
  commitmentMark,
  isSaltedPair,
  readDisclosed,
  unknownMark,
  notCheckedText,
  withheldUnknownText,
  shownMark,
} from "./disclosure-commitment.js";
import {
  CllLeafFormatError,
  loadCll,
  requireCll,
  requireCllForLeaf,
  type Cll,
} from "./cll.js";
export { CllLeafFormatError, CllUnavailableError } from "./cll.js";
export type { TrustedKey } from "@action-state-group/cll";
import type { TrustedKey } from "@action-state-group/cll";
import {
  requireCheckpointKeySupport,
  snapshotCheckpointKeys,
  checkpointRefusal,
  orderOnlyClaims,
} from "./cll-checkpoint.js";
import {
  decodeStrictJson,
  digestCapability,
  isHex64,
  probeEd25519,
  jcs,
  jsonDigest,
  JsonNumber,
  setMember,
  Sha256UnavailableError,
  Computations,
  rethrowComputationFailure,
  sha256Hex,
  type ParsedJson,
} from "./json.js";
import { MAX_NESTING_DEPTH, nestedTooDeep } from "./nesting.js";
import {
  base64UrlDecode,
  claimNoPosition,
  decodeCose,
  encodeBase64Url,
  hex,
  integer,
  leafFormatOf,
  loadCheckpointMetadata,
  EARLIER_FORM_FINDING,
  isEarlierForm,
  isLaterForm,
  laterFormIdentity,
  malformedReceipts,
  LATER_FORM_FINDING,
  notRead,
  labelledEarlierForm,
  object,
  parseProof,
  peerCall,
  signedCheckpointFields,
  verifyProof,
  type CheckpointMetadata,
  type LeafFormat,
} from "./cll-checkpoint.js";
export type { LeafFormat } from "./cll-checkpoint.js";
import {
  DISCLOSURE_INELIGIBLE_FIELD,
  DISCLOSURE_MATCH,
  DISCLOSURE_MISMATCH,
  DISCLOSURE_UNCHECKED,
  COMMITMENT_SALTED_PAIR,
  DISCLOSURE_NO_COMMITTED_DIGEST,
} from "./disclosure-envelope.js";
import { resolveDisclosurePath } from "./disclosure-path.js";
import {
  extensionInterpreter,
  type ExtensionInterpreterId,
} from "./extension-interpreters.js";
import {
  COMPOSED_KIND,
  verifyComposed,
  type ComposedResult,
  type SignatureVerifier,
} from "./composed.js";
import {
  verifyProducerEnvelope,
  verifyRecordSignature,
  type RecordSignatureVerdict,
} from "./producer-envelope-verification.js";
import { snapshotKeys, type CoseKey } from "./cosekey.js";
import {
  addRecordKeys,
  readRecordKeys,
  RECORD_KEYS_V1,
  recordKeysFor,
  type RecordKeySource,
  type RecordKeysReport,
} from "./record-keys.js";
import {
  categoryCoverageFails,
  checkCategoryCoverage,
  type CategoryCoverageInputs,
  type CategoryCoverageResult,
} from "./category-coverage.js";
import {
  PARENT_LOG_WITNESS_KIND,
  verifyParentLogWitness,
  type ParentWitnessResult,
} from "./parent-witness.js";
import { disclosureEligibleFields } from "./registries.js";
import {
  verifyClass1,
  verifyClass1Outcome,
  type VerificationResult,
} from "./verify.js";
import {
  verifyWitnessReceipts,
  type SignedCheckpointFields,
  type WitnessReceiptResult,
} from "./witness.js";
import type { CountersignerSource } from "./countersignature-stamp.js";
import type {
  DisclosureField,
  DisclosureResolution,
  ObjectValue,
  RecordWithId,
} from "./evidence-graph.js";

export interface ClaimResult {
  readonly status: "pass" | "withheld" | "fail";
  readonly findings: readonly string[];
}
export interface DisclosureResult {
  readonly capsuleId: string;
  readonly member: string;
  readonly status: string;
  /**
   * With `disclosure_unchecked`: the record's commitment mark as a person may
   * be shown it (`shownMark`).
   */
  readonly mark?: string;
}
/**
 * One `extensions` member, as this verifier and viewer stand towards it.
 *
 * `integrityCovered` is whether the block is bound into the computed bundle
 * digest: true exactly when `bundleDigest` was computed, because the
 * canonical form it hashes includes `extensions` (Evidence Bundle -01,
 * "Bundle Digest and Countersignatures"). It says the bytes are pinned, never
 * that their meaning is understood or correct.
 *
 * `interpreted` means this library has a module that applies the kind's
 * meaning AND that module's own reader accepts this block; `interpreter`
 * names the module. Every other block -- an unknown kind, a kind with no
 * module here, a block its reader ignores -- is `uninterpreted` and its
 * semantics are never applied (draft "Typed Extensions").
 *
 * A composed/v1 block is verified by this verifier whatever its status (as
 * the Go reference does, go/bundle/bundle.go `extensions`): `composed`
 * carries that verification. `status` says only whether a viewer module
 * applies the block's meaning; a malformed block is `uninterpreted`.
 *
 * In strict mode a `parent-log-witness/v1` block's entry carries that
 * block's strict result status (`pass`, `withheld` or `fail`,
 * {@link StrictBundleResult.parentWitness}); plain mode leaves it
 * `uninterpreted`.
 */
export type ExtensionResult =
  | {
      readonly kind: string;
      readonly status: "interpreted";
      readonly interpreter: ExtensionInterpreterId;
      readonly integrityCovered: boolean;
      /** composed/v1 only: the block's verification (`composed.ts`). */
      readonly composed?: ComposedResult;
    }
  | {
      readonly kind: string;
      readonly status: "uninterpreted";
      readonly integrityCovered: boolean;
      /** composed/v1 only: the block's verification (`composed.ts`). */
      readonly composed?: ComposedResult;
    }
  | {
      readonly kind: typeof PARENT_LOG_WITNESS_KIND;
      readonly status: ParentWitnessResult["status"];
      readonly integrityCovered: boolean;
      readonly composed?: never;
    };
export type { ExtensionInterpreterId } from "./extension-interpreters.js";
export type {
  SignedCheckpointFields,
  WitnessBinding,
  WitnessGrade,
  WitnessReceiptResult,
} from "./witness.js";
export interface CountersignatureResult {
  readonly value: unknown;
  readonly status: "unverified";
}
export interface ProducerSelfReport {
  readonly value: unknown;
  readonly status: "producer_self_report";
}
/**
 * The result of {@link verifyBundle}. Unless the checkpoint was authenticated,
 * an `intervalCoverage` or `perRecordMembership` that did not fail is
 * `withheld`, `checkpoint_unverified`. With `strict`, the two are the strict
 * readings, and `strict` carries the strict claims and the verdict.
 */
export interface BundleVerificationResult {
  readonly bundleDigest?: string;
  readonly graphClosure: ClaimResult;
  readonly intervalCoverage: ClaimResult;
  readonly perRecordMembership: ClaimResult;
  readonly disclosures: readonly DisclosureResult[];
  readonly extensions: readonly ExtensionResult[];
  readonly countersignatures: readonly CountersignatureResult[];
  readonly verification?: ProducerSelfReport;
  readonly capsuleResults: Readonly<Record<string, VerificationResult>>;
  /**
   * The `category_coverage` member's five properties, in report order
   * (`category-coverage.ts`), or null when the Bundle carries no such member.
   * Filled in both modes.
   */
  readonly categoryCoverage: CategoryCoverageResult | null;
  /**
   * Set only for a well-formed empty-history Bundle (draft -02,
   * "Empty-History Bundles"): the member shows no history. `since` is the
   * timestamp of its signed checkpoint, or null when it carries none that
   * verifies.
   */
  readonly history?: { readonly state: "none"; readonly since: string | null };
  /**
   * Set with `history`: the checkpoint claim, as the strict checks read it. A
   * page refuses an empty-history Bundle whose checkpoint failed, whether or
   * not it reached a strict verdict.
   */
  readonly historyCheckpoint?: ClaimResult;
  /**
   * Set for a Bundle of the empty-history shape (an empty `records` list and
   * no `root`), well formed or not, whose `checkpoint.cose` verifies: the key
   * that signed it and its timestamp. A `controller_binding` join with such a
   * member is derived from this side (`composed.ts`).
   */
  readonly emptyHistoryCheckpoint?: {
    readonly keyId: string;
    readonly timestamp: string;
  };
  /** Only with `strict`. */
  readonly strict?: StrictBundleResult;
}
/**
 * `categorySets`, `categoryRequest` and `recordCategories` are the inputs a
 * Bundle cannot carry for its `category_coverage` member
 * ({@link CategoryCoverageInputs}). In strict mode a `FAIL` of its form,
 * signature or consistency makes the verdict `INVALID`.
 */
export interface VerifyBundleOptions extends CategoryCoverageInputs {
  /**
   * The caller's COSE_Key public keys for records signed with ML-DSA-65
   * (-49) or ML-DSA-87 (-50): used for strict record signatures and for the
   * signatures a `composed/v1` extension derives from, nested ones included.
   * The strict reading also uses the keys a `record-keys/v1` block carries,
   * for record signatures alone. A signature that verifies shows it matches
   * the key, not that the key belongs to any named signer.
   */
  readonly candidateKeys?: readonly CoseKey[];
  /**
   * The keys the caller trusts to sign checkpoints, each for one log: the
   * Bundle's, its composed members' and its `parent-log-witness` block's. Not
   * given, an Ed25519 checkpoint verifies under the key its `kid` carries.
   * Given, empty included, a checkpoint verifies only under a key trusted for
   * its log, which is how an ML-DSA checkpoint is checked. Refused (throws)
   * where the loaded cll cannot take keys, as in a browser build of a cll
   * without `checkpointOutcome`. A checkpoint no key covers is `withheld`
   * (`checkpoint_unverified`). So is one that states a later form this version
   * does not know, under a signature a key given here verifies: what rests on
   * it also carries `checkpoint_later_form`.
   */
  readonly checkpointKeys?: readonly TrustedKey[];
  /**
   * The Controller Binding records and revocation statements delivered beside
   * the Bundle, from which a `composed/v1` `controller_binding` join is
   * derived (draft -02, "Controller Binding Records"). Without the record a
   * join names, it is not derivable.
   */
  readonly controllerBindings?: readonly Record<string, unknown>[];
  readonly bindingRevocations?: readonly Record<string, unknown>[];
  /**
   * The deployment's signature profile checks for a `composed/v1` member's
   * carried refusal and response (draft -03, "Carried Signature Profiles"),
   * such as `verifyCarriedRefusal` and `verifyCarriedResponse`. Without them
   * every carried signature is signature-unverified.
   */
  readonly refusalSignature?: SignatureVerifier;
  readonly responseSignature?: SignatureVerifier;
  /**
   * Add the checks a verifier handing a verdict to a person needs
   * (vectors/bundle/strict/README.md): each record's producer signature, the
   * checkpoint read only from its signed COSE form, producer-selected
   * Bundles, the `disclosures` overlay as one claim, the witness receipts in
   * `checkpoint.witnesses`, and a verdict.
   */
  readonly strict?: boolean;
  /** Strict only: an unsigned record fails the `signatures` claim. */
  readonly requireSignature?: boolean;
  /**
   * Strict only: the witness directory (a parsed `witnesses.json`, or its
   * row list) whose keys witness receipts are checked under. Without one no
   * witness is trusted and every receipt is `withheld`.
   */
  readonly witnessDirectory?: unknown;
}
/** The gating claims of a strict verification, in report order. */
export type StrictClaimName =
  | "records"
  | "signatures"
  | "graph_closure"
  | "checkpoint"
  | "interval_coverage"
  | "per_record_membership"
  | "disclosures";
export interface StrictClaim extends ClaimResult {
  readonly name: StrictClaimName;
}
/** One object of the Bundle's `records` list, in order. */
export interface StrictRecordResult {
  readonly capsuleId: string;
  /** The plain verifier verified the record under its carried capsule_id. */
  readonly identityOk: boolean;
  readonly signature: RecordSignatureVerdict;
  readonly keyId: string | null;
  /**
   * For an `unchecked` record whose ML-DSA key no candidate resolved, the hex
   * protected `kid` of its envelope: the key the signature needs (`keyId` may
   * name it in the other thumbprint hash).
   */
  readonly kid?: string;
  /**
   * For an `authored` record under an ML-DSA key, whether that key was
   * supplied by the caller or carried in the Bundle's record-keys/v1 block. A
   * carried key shows only that the key the record names signed it, never
   * whose key it is.
   */
  readonly keySource?: RecordKeySource;
  /** `log_coordinates.seq` as the record's membership states it. */
  readonly seq: number | null;
  readonly messages: readonly string[];
}
export interface StrictWitnessesResult extends ClaimResult {
  readonly receipts: readonly WitnessReceiptResult[];
}
export interface StrictBundleResult {
  /**
   * A well-formed empty-history Bundle has no record to judge: `records`,
   * `signatures`, `interval_coverage` and `per_record_membership` are
   * `withheld` (`no_records`), also with `requireSignature`, so it is
   * `INCOMPLETE` unless another check fails.
   *
   * `VALID` when every claim passed, `INVALID` when one failed, the
   * witnesses or the parent-log witness failed or a gating
   * `category_coverage` property failed,
   * `INCOMPLETE` otherwise.
   */
  readonly verdict: "VALID" | "INCOMPLETE" | "INVALID";
  /** `bundle_kind` is `evidence-bundle/v2` and `bundle_version` is `"2"`. */
  readonly kindOk: boolean;
  readonly claims: readonly StrictClaim[];
  /**
   * Reported beside the claims, never one of them: only a failing receipt
   * changes the verdict. Null for a Bundle refused by its kind.
   */
  readonly witnesses: StrictWitnessesResult | null;
  readonly records: readonly StrictRecordResult[];
  /** The record-keys/v1 block's report; absent when there is no block. */
  readonly recordKeys?: RecordKeysReport;
  /** The `checkpoint` claim passed. */
  readonly checkpointAuthenticated: boolean;
  /**
   * The signed checkpoint's own fields (from `checkpoint.cose`) and the
   * Bundle's `witnesses` list, when it authenticated.
   */
  readonly signedCheckpoint?: SignedCheckpointFields & {
    readonly witnesses: readonly unknown[];
  };
  /**
   * Whether every record's `key_id` is the signed checkpoint's `key_id`, when
   * the checkpoint authenticated and there is a record. Reported, never gates.
   */
  readonly signerMatchesCheckpoint: boolean | null;
  /**
   * The `parent-log-witness/v1` result when the Bundle carries that
   * extension, else null (also for a Bundle refused by its kind). Like
   * `witnesses` it is reported beside the claims: only a `fail` changes the
   * verdict.
   */
  readonly parentWitness: ParentWitnessResult | null;
  /**
   * The checks that make a page refuse the Bundle: each failed claim by name,
   * `witnesses`, `parent_witness` and `category_coverage`. Empty unless the
   * verdict is `INVALID`, and empty too for the one `INVALID` a page still
   * shows: nothing failed but per-record membership, only for records that
   * claim no log position (not yet checkpointed), under a checkpoint that was
   * authenticated or carries no signature. `bundleVerified` is false while
   * this names anything.
   */
  readonly refusals: readonly StrictRefusal[];
  /** No key here covers the checkpoint, so its signature was not checked. */
  readonly checkpointUncovered?: true;
}
export type StrictRefusal =
  | StrictClaimName
  | "witnesses"
  | "parent_witness"
  | "category_coverage";
export type StrictBundleVerificationResult = BundleVerificationResult & {
  readonly strict: StrictBundleResult;
};
/**
 * Thrown by strict {@link verifyBundle} where this runtime has no Ed25519
 * verifier (no SubtleCrypto, or one without Ed25519): no strict verdict can
 * be reached, which is not a failed verification.
 */
export class Ed25519UnavailableError extends Error {
  public constructor() {
    super("strict Bundle verification needs Ed25519, which this runtime lacks");
    this.name = "Ed25519UnavailableError";
  }
}
type Bundle = Record<string, unknown>;
const pass = (): ClaimResult => ({ status: "pass", findings: [] });
const withheld = (...findings: string[]): ClaimResult => ({
  status: "withheld",
  findings,
});
const fail = (...findings: string[]): ClaimResult => ({
  status: "fail",
  findings,
});

/** Encode a Bundle as unpadded RFC 4648 base64url over UTF-8 JCS bytes. */
export function encodeFragment(bundle: unknown): string {
  return encodeBase64Url(jcs(bundle));
}
/**
 * Decode an unpadded Evidence Bundle URL fragment without verifying its claims.
 *
 * Integers spelled as plain decimal within the safe range become numbers. Any
 * other number keeps its spelling as a {@link JsonNumber}, so a float-spelled
 * `2.0` fails the same integer checks it fails in Go, Python and Rust instead
 * of being read as `2`.
 */
export function decodeFragment(fragment: string): unknown {
  if (!/^[A-Za-z0-9_-]*$/u.test(fragment))
    throw new TypeError("fragment base64url");
  try {
    return plainIntegers(
      decodeStrictJson(base64UrlDecode(fragment), { lastDuplicateWins: true }),
    );
  } catch (error) {
    throw new TypeError("fragment UTF-8 JSON");
  }
}
function plainIntegers(value: ParsedJson): unknown {
  if (value instanceof JsonNumber) {
    if (!/^-?(?:0|[1-9]\d*)$/u.test(value.raw)) return value;
    const number = Number(value.raw);
    return Number.isSafeInteger(number) ? number : value;
  }
  if (Array.isArray(value)) return value.map(plainIntegers);
  if (value === null || typeof value !== "object") return value;
  const out: Record<string, unknown> = {};
  for (const [key, member] of Object.entries(value))
    setMember(out, key, plainIntegers(member));
  return out;
}
/** Compute SHA-256(JCS(bundle without countersignatures)). */
export async function bundleDigest(bundle: Bundle): Promise<string> {
  return sha256Hex(
    jcs(
      Object.fromEntries(
        Object.entries(bundle).filter(([key]) => key !== "countersignatures"),
      ),
    ),
  );
}
function checkpointKeyOption(keys: readonly TrustedKey[] | undefined) {
  const copy = snapshotCheckpointKeys(keys);
  return copy === undefined ? {} : { checkpointKeys: copy };
}

/**
 * Verify independent Evidence Bundle claims and the disclosure overlay.
 * `{ strict: true }` adds the strict checks and a verdict
 * ({@link VerifyBundleOptions}).
 */
export async function verifyBundle(
  bundle: unknown,
  options: VerifyBundleOptions & { readonly strict: true },
): Promise<StrictBundleVerificationResult>;
export async function verifyBundle(
  bundle: unknown,
  options?: VerifyBundleOptions,
): Promise<BundleVerificationResult>;
export async function verifyBundle(
  bundle: unknown,
  given: VerifyBundleOptions = {},
): Promise<BundleVerificationResult> {
  const options: VerifyBundleOptions = {
    ...given,
    candidateKeys: snapshotKeys(given.candidateKeys),
    ...checkpointKeyOption(given.checkpointKeys),
  };
  await requireCheckpointKeySupport(options.checkpointKeys);
  // Every check below hashes. With no SHA-256 nothing can be checked, and a
  // result here would read as a failed check, so there is none.
  if (digestCapability() === "none") throw new Sha256UnavailableError();
  const computations = new Computations();
  if (
    options.strict === true &&
    !(await computations.attempt(probeEd25519, true))
  )
    throw new Ed25519UnavailableError();
  const { plain, strict } = await verifyPlainAndStrict(
    bundle,
    options,
    computations,
  );
  // With a failed computation the result stands only if it already says the
  // Bundle is wrong.
  computations.rejectUnless(
    strict === undefined
      ? provenWrong(plain)
      : strict.strict.verdict === "INVALID",
  );
  return strict ?? plain;
}
/**
 * The plain result and, with `strict`, the strict one computed from it, so
 * a caller that needs both runs the plain checks once.
 */
async function verifyPlainAndStrict(
  bundle: unknown,
  options: VerifyBundleOptions,
  computations: Computations,
): Promise<{
  plain: BundleVerificationResult;
  strict?: StrictBundleVerificationResult;
}> {
  try {
    // A Bundle nested more than MAX_NESTING_DEPTH levels deep is refused
    // before any recursive check, as in Go, Python and Rust.
    if (nestedTooDeep(bundle))
      throw new RangeError(
        `Bundle nests more than ${MAX_NESTING_DEPTH} levels`,
      );
    const plain = await verifyPlain(bundle, options, computations);
    const strictResult =
      options.strict === true
        ? await strict(
            plain,
            object(bundle) ? bundle : undefined,
            options,
            computations,
          )
        : undefined;
    return await computations.attempt(
      async () =>
        labelLaterForm(
          bundle,
          options,
          await labelEarlierForm(bundle, options, plain, strictResult),
        ),
      strictResult === undefined ? { plain } : { plain, strict: strictResult },
    );
  } catch (error) {
    // A Bundle nested too deeply, or beyond what this implementation can
    // read (a stack overflow), is a RangeError. It is refused, never raised:
    // every claim is bundle_malformed and, in strict mode, the verdict is
    // INVALID.
    if (!(error instanceof RangeError)) throw error;
    const plain = malformedBundle();
    return options.strict === true
      ? {
          plain,
          strict: {
            ...plain,
            strict: {
              verdict: "INVALID",
              kindOk: false,
              claims: [{ name: "records", ...fail("bundle_malformed") }],
              witnesses: null,
              records: [],
              checkpointAuthenticated: false,
              signerMatchesCheckpoint: null,
              parentWitness: null,
              refusals: ["records"],
            },
          },
        }
      : { plain };
  }
}
/**
 * `checkpoint_earlier_form` on the claims that rest on the Bundle's checkpoint
 * when it is in the draft -01 form. A failed claim is left as it is.
 */
async function labelEarlierForm(
  bundle: unknown,
  options: VerifyBundleOptions,
  plain: BundleVerificationResult,
  strictResult: StrictBundleVerificationResult | undefined,
): Promise<{
  plain: BundleVerificationResult;
  strict?: StrictBundleVerificationResult;
}> {
  const stated =
    object(bundle) && object(bundle.checkpoint)
      ? bundle.checkpoint.cose
      : undefined;
  const unlabelled =
    strictResult === undefined ? { plain } : { plain, strict: strictResult };
  if (!(await isEarlierForm(decodeCose(stated), options.checkpointKeys)))
    return unlabelled;
  const labelled = <T extends BundleVerificationResult>(result: T): T => ({
    ...result,
    intervalCoverage: labelledEarlierForm(result.intervalCoverage),
    perRecordMembership: labelledEarlierForm(result.perRecordMembership),
    ...(result.historyCheckpoint === undefined
      ? {}
      : {
          historyCheckpoint: labelledEarlierForm(result.historyCheckpoint),
        }),
  });
  if (strictResult === undefined) return { plain: labelled(plain) };
  const result = labelled(strictResult);
  const { witnesses } = result.strict;
  return {
    plain: labelled(plain),
    strict: {
      ...result,
      strict: {
        ...result.strict,
        // Witness receipts rest on the checkpoint only when some verified.
        witnesses:
          witnesses?.status === "pass"
            ? labelledEarlierForm(witnesses)
            : witnesses,
        claims: result.strict.claims.map((claim) =>
          ["checkpoint", "interval_coverage", "per_record_membership"].includes(
            claim.name,
          )
            ? labelledEarlierForm(claim)
            : claim,
        ),
      },
    },
  };
}
/**
 * Withholds, and labels `checkpoint_later_form`, what rests on the Bundle's
 * checkpoint when it is of a form this version does not know. A failed claim,
 * and one that had no record to run on, is left as it is.
 */
async function labelLaterForm(
  bundle: unknown,
  options: VerifyBundleOptions,
  results: {
    plain: BundleVerificationResult;
    strict?: StrictBundleVerificationResult;
  },
): Promise<{
  plain: BundleVerificationResult;
  strict?: StrictBundleVerificationResult;
}> {
  const stated =
    object(bundle) && object(bundle.checkpoint)
      ? bundle.checkpoint.cose
      : undefined;
  if (!(await isLaterForm(decodeCose(stated), options.checkpointKeys)))
    return results;
  const withLabel = <T extends { readonly findings: readonly string[] }>(
    claim: T,
  ): T =>
    claim.findings.includes(LATER_FORM_FINDING)
      ? claim
      : { ...claim, findings: [...claim.findings, LATER_FORM_FINDING] };
  const held = <T extends ClaimResult>(claim: T): T =>
    claim.status === "fail" || claim.findings.join() === "no_records"
      ? claim
      : withLabel({ ...claim, ...unanchored(claim) });
  const labelled = <T extends BundleVerificationResult>(result: T): T => ({
    ...result,
    intervalCoverage: held(result.intervalCoverage),
    perRecordMembership: held(result.perRecordMembership),
  });
  const { plain, strict } = results;
  if (strict === undefined) return { plain: labelled(plain) };
  const { witnesses, claims } = strict.strict;
  return {
    plain: labelled(plain),
    strict: {
      ...labelled(strict),
      strict: {
        ...strict.strict,
        // Receipts that are carried rest on the checkpoint; with none there is
        // nothing to label.
        witnesses: witnesses?.findings.includes("checkpoint_unverified")
          ? withLabel(witnesses)
          : witnesses,
        claims: claims.map((claim) =>
          claim.name === "interval_coverage" ||
          claim.name === "per_record_membership"
            ? held(claim)
            : claim,
        ),
      },
    },
  };
}
/** The result for input that is not a readable Bundle. */
function malformedBundle(): BundleVerificationResult {
  const invalid = fail("bundle_malformed");
  return {
    graphClosure: invalid,
    intervalCoverage: invalid,
    perRecordMembership: invalid,
    disclosures: [],
    extensions: [],
    countersignatures: [],
    capsuleResults: {},
    categoryCoverage: null,
  };
}
/** Whether a plain result says something in the Bundle is wrong. */
function provenWrong(plain: BundleVerificationResult): boolean {
  return (
    [
      plain.graphClosure,
      plain.intervalCoverage,
      plain.perRecordMembership,
      plain.historyCheckpoint,
    ].some((claim) => claim?.status === "fail") ||
    plain.disclosures.some(
      (d) =>
        d.status !== DISCLOSURE_MATCH &&
        d.status !== "withheld" &&
        d.status !== DISCLOSURE_UNCHECKED,
    ) ||
    Object.values(plain.capsuleResults).some((result) =>
      result.findings.some((finding) => finding.severity === "error"),
    )
  );
}
/**
 * With a failed computation, no claim reads as a pass: one that would have is
 * `withheld`, and says it was not checked.
 */
function unpassed<T extends ClaimResult>(
  claim: T,
  computations: Computations,
): T {
  const failure = computations.failure;
  return failure !== undefined && claim.status === "pass"
    ? {
        ...claim,
        status: "withheld",
        findings: [
          ...claim.findings,
          `not checked: ${failure.operation} could not be computed`,
        ],
      }
    : claim;
}
async function verifyPlain(
  bundle: unknown,
  options: VerifyBundleOptions,
  computations: Computations,
): Promise<BundleVerificationResult> {
  if (!object(bundle)) return malformedBundle();
  let digest: string | undefined;
  try {
    digest = await computations.attempt(() => bundleDigest(bundle));
  } catch {
    /* claims remain independently reportable */
  }
  const collected = await collectRecords(bundle.records, computations);
  let graphClosure: ClaimResult;
  let intervalCoverage: ClaimResult;
  let perRecordMembership: ClaimResult;
  let history: BundleVerificationResult["history"];
  let historyCheckpoint: ClaimResult | undefined;
  let emptyHistoryCheckpoint: BundleVerificationResult["emptyHistoryCheckpoint"];
  if (emptyHistory(bundle)) {
    graphClosure = emptyHistoryForm(bundle);
    [intervalCoverage, perRecordMembership] = [noRecords(), noRecords()];
    const { claim, signed } = await strictCheckpoint(
      object(bundle.checkpoint) ? bundle.checkpoint : {},
      object(bundle.completeness_certificate)
        ? bundle.completeness_certificate
        : {},
      options.checkpointKeys,
      computations,
    );
    if (signed !== undefined)
      emptyHistoryCheckpoint = {
        keyId: signed.key_id,
        timestamp: signed.timestamp,
      };
    if (graphClosure.status === "pass") {
      history = { state: "none", since: signed?.timestamp ?? null };
      historyCheckpoint = claim;
    } else if (
      object(bundle.checkpoint) &&
      graphClosure.findings.includes("checkpoint_authentication_invalid")
    ) {
      // A `cose` of null fails the strict checkpoint claim as malformed; the
      // form refused it as an authenticator, and the page names that. A
      // checkpoint that is no object has no signature to call failed.
      historyCheckpoint = fail("checkpoint_authentication_invalid");
    }
  } else {
    graphClosure = graph(bundle, collected.records, collected.findings);
    [intervalCoverage, perRecordMembership] = await completeness(
      bundle,
      collected.records,
      options.checkpointKeys,
      computations,
    );
  }
  const checkedDisclosures = await disclosures(
    Object.hasOwn(bundle, "disclosures") ? bundle.disclosures : {},
    collected.records,
    computations,
  );
  const extensionResults = await extensions(
    bundle,
    digest !== undefined,
    options,
    computations,
  );
  const categoryCoverage = await computations.attempt(
    () => checkCategoryCoverage(bundle, options),
    null,
  );
  // Everything that computes has run: nothing below may still pass if one
  // computation failed.
  graphClosure = unpassed(graphClosure, computations);
  intervalCoverage = unpassed(intervalCoverage, computations);
  perRecordMembership = unpassed(perRecordMembership, computations);
  if (historyCheckpoint !== undefined)
    historyCheckpoint = unpassed(historyCheckpoint, computations);
  if (computations.failure !== undefined) history = undefined;
  return {
    ...(digest === undefined ? {} : { bundleDigest: digest }),
    graphClosure,
    intervalCoverage,
    perRecordMembership,
    ...(history === undefined ? {} : { history }),
    ...(historyCheckpoint === undefined ? {} : { historyCheckpoint }),
    ...(emptyHistoryCheckpoint === undefined ? {} : { emptyHistoryCheckpoint }),
    disclosures: checkedDisclosures,
    extensions: extensionResults,
    countersignatures: Array.isArray(bundle.countersignatures)
      ? bundle.countersignatures.map((value) => ({
          value,
          status: "unverified",
        }))
      : [],
    ...(Object.hasOwn(bundle, "verification")
      ? {
          verification: {
            value: bundle.verification,
            status: "producer_self_report" as const,
          },
        }
      : {}),
    capsuleResults: collected.results,
    categoryCoverage,
  };
}
// The checkpoint fields a signed COSE checkpoint states; in strict mode the
// Bundle's JSON copy must match every one it carries.
const SIGNED_CHECKPOINT_FIELDS = [
  "log_id",
  "mmr_size",
  "root",
  "key_id",
  "timestamp",
  "prev_size",
  "prev_root",
] as const;
/**
 * `completeness.selection` of a producer-selected Bundle: records the
 * producer picked from its log, each proven on its own, with no claim about
 * the records between them (Bundle -02).
 */
export const SELECTION_PRODUCER_SELECTED = "producer-selected";
/** The interval coverage finding of a producer-selected Bundle. */
export const SELECTION_NOT_CHECKABLE = "selection_not_checkable";
/**
 * The finding for a `completeness.selection` value naming a certificate mode
 * this verifier does not implement (Bundle -02): interval coverage and
 * per-record membership are withheld, never failed.
 */
export const CERTIFICATE_MODE_UNSUPPORTED = "certificate_mode_unsupported";
/** The finding for a `leaf` with any value but the two leaf formats (Bundle -05). */
export const LEAF_FORMAT_INVALID = "leaf_format_invalid";
/** A well-formed completeness certificate that cannot be checked without cll. */
export const COMPLETENESS_VERIFIER_UNAVAILABLE =
  "completeness_verifier_unavailable";

async function strict(
  plain: BundleVerificationResult,
  bundle: Bundle | undefined,
  options: VerifyBundleOptions,
  computations: Computations,
): Promise<StrictBundleVerificationResult> {
  if (
    bundle === undefined ||
    bundle.bundle_kind !== "evidence-bundle/v2" ||
    bundle.bundle_version !== "2"
  )
    return {
      ...plain,
      strict: {
        verdict: "INVALID",
        kindOk: false,
        claims: [{ name: "records", ...fail("not_an_evidence_bundle_v2") }],
        witnesses: null,
        records: [],
        checkpointAuthenticated: false,
        signerMatchesCheckpoint: null,
        parentWitness: null,
        refusals: ["records"],
      },
    };
  const seqs = membershipSeqs(bundle);
  const records: StrictRecordResult[] = [];
  const seen = new Set<string>();
  // Records whose identity or signature could not be computed: neither is a
  // failure of that record.
  const identityUncomputed = new Set<StrictRecordResult>(),
    signatureUncomputed = new Set<StrictRecordResult>();
  const carried = await computations.attempt(() => readRecordKeys(bundle));
  for (const record of Array.isArray(bundle.records) ? bundle.records : []) {
    if (!object(record)) continue;
    const id = capsuleIdOf(record);
    let source: RecordKeySource | undefined;
    const graded = await computations.attempt(async () => {
      const chosen = await recordKeysFor(
        record,
        options.candidateKeys ?? [],
        carried?.keys ?? [],
      );
      source = chosen.source;
      return verifyRecordSignature(record, chosen.keys);
    });
    const { verdict, messages, kid } = graded ?? {
      verdict: "unchecked" as const,
      messages: [`capsule_id=${id}: signature not checked: computation failed`],
      kid: undefined,
    };
    // A repeated capsule_id is a second record the plain verifier skipped.
    const result =
      !seen.has(id) && Object.hasOwn(plain.capsuleResults, id)
        ? plain.capsuleResults[id]
        : undefined;
    const uncomputed = !seen.has(id) && computations.uncomputedRecords.has(id);
    seen.add(id);
    records.push({
      capsuleId: id,
      identityOk: result?.ok === true && result.capsuleId === id,
      signature: verdict,
      keyId: typeof record.key_id === "string" ? record.key_id : null,
      ...(kid === undefined ? {} : { kid }),
      ...(verdict === "authored" && source !== undefined
        ? { keySource: source }
        : {}),
      seq: seqs.get(id) ?? null,
      messages,
    });
    if (uncomputed) identityUncomputed.add(records.at(-1)!);
    if (graded === undefined) signatureUncomputed.add(records.at(-1)!);
  }
  const identityFindings = records
    .filter((r) => !r.identityOk && !identityUncomputed.has(r))
    .map((r) => `record_identity_invalid:${r.capsuleId}`);
  // Only a well-formed empty history: it has nothing to judge, which is not
  // a failure. Any other Bundle with no records fails below.
  const empty = plain.history !== undefined;
  const identity: ClaimResult = empty
    ? noRecords()
    : records.length && !identityFindings.length
      ? pass()
      : records.length
        ? fail(...identityFindings)
        : fail("no_records");

  const invalidSignatures = records.filter((r) => r.signature === "invalid"),
    unclaimed = records.filter((r) => r.signature === "unclaimed"),
    // A signature this runtime cannot check is never a pass.
    unchecked = records.filter(
      (r) => r.signature === "unchecked" && !signatureUncomputed.has(r),
    );
  const signatureFindings = [
    ...invalidSignatures.map(
      (r) => `producer_signature_invalid:${r.capsuleId}`,
    ),
    ...unchecked.map((r) => `producer_signature_unchecked:${r.capsuleId}`),
    ...unclaimed.map((r) => `producer_signature_unclaimed:${r.capsuleId}`),
  ];
  const signatures: ClaimResult = empty
    ? noRecords()
    : invalidSignatures.length ||
        ((unclaimed.length || unchecked.length) &&
          options.requireSignature === true) ||
        !records.length
      ? fail(...signatureFindings)
      : {
          status:
            unclaimed.length || unchecked.length || signatureUncomputed.size
              ? "withheld"
              : "pass",
          findings: signatureFindings,
        };

  const stated = object(bundle.checkpoint) ? bundle.checkpoint : {};
  const checkpoint = await strictCheckpoint(
    stated,
    object(bundle.completeness_certificate)
      ? bundle.completeness_certificate
      : {},
    options.checkpointKeys,
    computations,
  );
  const authenticated = checkpoint.signed !== undefined;

  let intervalCoverage = plain.intervalCoverage,
    perRecordMembership = plain.perRecordMembership;
  if (
    !empty &&
    object(bundle.completeness) &&
    bundle.completeness.selection === SELECTION_PRODUCER_SELECTED
  ) {
    // The certificate binds the producer's selection, not an interval: the
    // interval proof cannot be read, each record's own proof still can.
    intervalCoverage = {
      status: "withheld",
      findings: [SELECTION_NOT_CHECKABLE],
    };
    if (checkpoint.signed !== undefined)
      perRecordMembership = await selectedMembership(
        bundle,
        checkpoint.signed.root,
        checkpoint.signed.mmr_size,
        checkpoint.signed.log_id,
        computations,
      );
    else if (checkpoint.claim.status === "fail")
      // A signed checkpoint the stated copies contradict anchors nothing
      // (vectors/bundle/strict neg-producer-selected-*-log-id*).
      perRecordMembership =
        object(bundle.completeness_certificate) &&
        "non_record_leaves" in bundle.completeness_certificate
          ? fail("completeness_certificate_invalid")
          : { status: "withheld", findings: ["checkpoint_unverified"] };
    // Without a signed checkpoint the plain reading stands: each proof
    // against the stated checkpoint, withheld below unless it failed, as for
    // a range Bundle.
  }
  // An empty history has no proof for a checkpoint to anchor.
  if (!empty && !authenticated) {
    intervalCoverage = unanchored(intervalCoverage);
    perRecordMembership = unanchored(perRecordMembership);
  }

  const claims: StrictClaim[] = [
    { name: "records", ...identity },
    { name: "signatures", ...signatures },
    { name: "graph_closure", ...plain.graphClosure },
    { name: "checkpoint", ...checkpoint.claim },
    { name: "interval_coverage", ...intervalCoverage },
    { name: "per_record_membership", ...perRecordMembership },
  ];
  if (Object.hasOwn(bundle, "disclosures")) {
    const failed = plain.disclosures
      .filter((d) => d.status !== DISCLOSURE_MATCH && d.status !== "withheld")
      .map((d) => `${d.status}:${d.capsuleId}:${d.member}`);
    // A value under a commitment mark this reader does not know was not
    // compared: something not shown, unless something also failed.
    const onlyUnchecked = plain.disclosures.every(
      (d) =>
        d.status === DISCLOSURE_MATCH ||
        d.status === "withheld" ||
        d.status === DISCLOSURE_UNCHECKED,
    );
    claims.push({
      name: "disclosures",
      ...(failed.length === 0
        ? pass()
        : onlyUnchecked
          ? withheld(...failed)
          : fail(...failed)),
    });
  }

  const witnesses = await computations.attempt(
    async () => {
      const malformed =
        checkpoint.laterForm === undefined
          ? []
          : await malformedReceipts(stated.witnesses);
      return malformed.length > 0
        ? { status: "fail" as const, findings: malformed, receipts: [] }
        : verifyWitnessReceipts(
            stated.witnesses,
            checkpoint.signed,
            checkpoint.cose,
            options.witnessDirectory,
          );
    },
    { status: "withheld" as const, findings: [], receipts: [] },
  );
  const parentWitness =
    object(bundle.extensions) &&
    Object.hasOwn(bundle.extensions, PARENT_LOG_WITNESS_KIND)
      ? await computations.attempt(
          () =>
            verifyParentLogWitness(
              (bundle.extensions as Bundle)[PARENT_LOG_WITNESS_KIND],
              checkpoint.signed,
              checkpoint.cose ?? checkpoint.laterForm,
              options.witnessDirectory,
              options.checkpointKeys,
            ),
          null,
        )
      : null;
  const checkpointKey = checkpoint.signed?.key_id;
  const failures: StrictRefusal[] = [
    ...claims
      .filter((claim) => claim.status === "fail")
      .map((claim) => claim.name),
    ...(witnesses.status === "fail" ? (["witnesses"] as const) : []),
    ...(parentWitness?.status === "fail" ? (["parent_witness"] as const) : []),
    ...(categoryCoverageFails(plain.categoryCoverage)
      ? (["category_coverage"] as const)
      : []),
  ];
  const shown = claims.map((claim) => unpassed(claim, computations));
  const parentShown =
    parentWitness === null ? null : unpassed(parentWitness, computations);
  const failed = failures.length > 0;
  const notYetCheckpointed =
    failures.length === 1 &&
    failures[0] === "per_record_membership" &&
    (authenticated ||
      checkpoint.claim.findings.includes("checkpoint_signature_absent")) &&
    claimNoPosition(bundle, perRecordMembership.findings);
  // The plain claims were settled before the strict checks computed: a failure
  // there takes their pass too.
  const { history, historyCheckpoint, ...rest } = plain;
  return {
    ...rest,
    graphClosure: unpassed(plain.graphClosure, computations),
    ...(history === undefined || computations.failure !== undefined
      ? {}
      : { history }),
    ...(historyCheckpoint === undefined
      ? {}
      : {
          historyCheckpoint: unpassed(historyCheckpoint, computations),
        }),
    extensions: plain.extensions.map((extension): ExtensionResult => {
      if (parentShown !== null && extension.kind === PARENT_LOG_WITNESS_KIND)
        return {
          kind: PARENT_LOG_WITNESS_KIND,
          status: parentShown.status,
          integrityCovered: extension.integrityCovered,
        };
      // This reading applies a well-formed block to the record signatures.
      if (
        extension.kind === RECORD_KEYS_V1 &&
        carried?.report?.malformedBlock === false
      )
        return {
          kind: RECORD_KEYS_V1,
          status: "interpreted",
          interpreter: "record-keys",
          integrityCovered: extension.integrityCovered,
        };
      return extension;
    }),
    intervalCoverage: unpassed(intervalCoverage, computations),
    perRecordMembership: unpassed(perRecordMembership, computations),
    strict: {
      // A parent-log-witness checkpoint that no key covers is also
      // something not shown.
      verdict: failed
        ? "INVALID"
        : claims.every((claim) => claim.status === "pass") &&
            !parentWitness?.findings.includes("checkpoint_unverified")
          ? "VALID"
          : "INCOMPLETE",
      kindOk: true,
      claims: shown,
      witnesses: unpassed(witnesses, computations),
      // identityOk is a boolean: a record whose identity was not computed is
      // left out. Its signature finding, if any, is in the claims.
      ...(carried?.report === undefined ? {} : { recordKeys: carried.report }),
      records: records.filter((r) => !identityUncomputed.has(r)),
      checkpointAuthenticated: authenticated,
      ...(checkpoint.signed === undefined
        ? {}
        : {
            signedCheckpoint: {
              ...checkpoint.signed,
              witnesses: Array.isArray(stated.witnesses)
                ? stated.witnesses
                : [],
            },
          }),
      signerMatchesCheckpoint:
        checkpointKey && records.length
          ? records.every((r) => r.keyId === checkpointKey)
          : null,
      parentWitness: parentShown,
      refusals: notYetCheckpointed ? [] : failures,
      ...(checkpoint.uncovered === true ? { checkpointUncovered: true } : {}),
    },
  };
}

/**
 * Whether a Bundle has the shape of an empty-history Bundle: an empty
 * `records` list and no `root` member. Whether it is well formed is
 * {@link emptyHistoryForm}'s question.
 */
function emptyHistory(bundle: Bundle): boolean {
  return (
    Array.isArray(bundle.records) &&
    bundle.records.length === 0 &&
    !Object.hasOwn(bundle, "root")
  );
}

/**
 * Graph closure for an empty-history Bundle: nothing to close, so it passes
 * when the Bundle is well formed. `records_mode` is `complete`,
 * `payloads_mode` `none`, no certificate, disclosures or disclosure record
 * is carried, and `checkpoint.cose`, when present, is not null.
 */
function emptyHistoryForm(bundle: Bundle): ClaimResult {
  const findings: string[] = [];
  if (
    bundle.bundle_version !== "2" ||
    bundle.bundle_kind !== "evidence-bundle/v2"
  )
    findings.push("bundle_version_or_kind_invalid");
  const complete = object(bundle.completeness) ? bundle.completeness : {};
  const missing = complete.missing;
  if (
    !object(bundle.completeness) ||
    complete.records_mode !== "complete" ||
    complete.payloads_mode !== "none" ||
    (Object.hasOwn(complete, "missing") &&
      (!Array.isArray(missing) || missing.length !== 0))
  )
    findings.push("empty_history_completeness_invalid");
  for (const name of [
    "completeness_certificate",
    "disclosures",
    "disclosure_record",
  ])
    if (Object.hasOwn(bundle, name))
      findings.push(`empty_history_carries:${name}`);
  // A present checkpoint that is not an object (draft-mih-zhang-agent-
  // disclosure-bundle-03 s3.1, s6.4) is malformed, not an absent one. And
  // `"cose": null` states a signature and supplies none: read as absent it
  // would let a stripped checkpoint pass as an unsigned one.
  if (
    (Object.hasOwn(bundle, "checkpoint") && !object(bundle.checkpoint)) ||
    (object(bundle.checkpoint) &&
      Object.hasOwn(bundle.checkpoint, "cose") &&
      bundle.checkpoint.cose === null)
  )
    findings.push("checkpoint_authentication_invalid");
  return findings.length > 0 ? fail(...findings) : pass();
}

/** The claim of a check that has no record to run on. */
const noRecords = (): ClaimResult => ({
  status: "withheld",
  findings: ["no_records"],
});

/** A record's `capsule_id`, or "" when it is not a string. */
const capsuleIdOf = (record: Bundle): string =>
  typeof record.capsule_id === "string" ? record.capsule_id : "";

/** Python's `sorted()` order of strings: by code point, not UTF-16 unit. */
function byCodePoint(a: string, b: string): number {
  const left = Array.from(a, (c) => c.codePointAt(0)!),
    right = Array.from(b, (c) => c.codePointAt(0)!);
  for (let i = 0; i < Math.min(left.length, right.length); i += 1)
    if (left[i] !== right[i]) return left[i]! - right[i]!;
  return left.length - right.length;
}

/** JSON equality that keeps types apart (`1` is not `true` or `1.0`). */
const sameJson = (stated: unknown, signed: string | number): boolean =>
  typeof stated === typeof signed && stated === signed;

/**
 * The `checkpoint_field_mismatch` findings for each stated copy that differs
 * from the signed claims, and for the certificate's `log_id`.
 */
function checkpointCopyFindings(
  stated: Bundle,
  certificate: Bundle,
  signed: SignedCheckpointFields,
): string[] {
  return SIGNED_CHECKPOINT_FIELDS.filter(
    (name) =>
      (Object.hasOwn(stated, name) && !sameJson(stated[name], signed[name])) ||
      // The certificate's log_id is a second stated copy of the signed one
      // (bundle -01 §Completeness): either copy differing is one mismatch.
      (name === "log_id" &&
        Object.hasOwn(certificate, "log_id") &&
        !sameJson(certificate.log_id, signed.log_id)),
  ).map((name) => `checkpoint_field_mismatch:${name}`);
}

/**
 * Verify `checkpoint.cose` and hold the JSON copy, and the completeness
 * certificate's `log_id` when stated, to it. The signed fields
 * and the COSE bytes are returned only when the claim passed.
 */
async function strictCheckpoint(
  stated: Bundle,
  certificate: Bundle,
  checkpointKeys: readonly TrustedKey[] | undefined,
  computations: Computations,
): Promise<{
  claim: ClaimResult;
  signed?: SignedCheckpointFields;
  cose?: Uint8Array;
  /** No key here covers the checkpoint, so its signature was not checked. */
  uncovered?: true;
  /** The COSE bytes of a checkpoint of a form this version does not know. */
  laterForm?: Uint8Array;
}> {
  const encoded = stated.cose;
  // A present null states a signature and supplies none: malformed, as the
  // plain checks read it, never an unsigned checkpoint. Only the Bundle's own
  // member counts, as it does in the plain checks.
  if (encoded === null && Object.hasOwn(stated, "cose"))
    return { claim: fail("checkpoint_signature_malformed") };
  if (encoded === undefined || encoded === null)
    return {
      claim: { status: "withheld", findings: ["checkpoint_signature_absent"] },
    };
  const checkpointMetadata = await loadCheckpointMetadata();
  if (!checkpointMetadata)
    return {
      claim: {
        status: "withheld",
        findings: ["checkpoint_verifier_unavailable"],
      },
    };
  const cose = decodeCose(encoded);
  if (cose === undefined)
    return { claim: fail("checkpoint_signature_malformed") };
  const own = new Computations();
  const signed = await own.attempt(() =>
    signedCheckpointFields(cose, checkpointMetadata, checkpointKeys),
  );
  computations.record(own.failure);
  const missing = (["log_id", "mmr_size", "root"] as const)
    .filter((name) => !Object.hasOwn(stated, name))
    .map((name) => `checkpoint_field_missing:${name}`);
  if (signed === undefined) {
    // A check that could not run says what an uncovered key says: not shown.
    const refusal =
      own.failure === undefined
        ? await computations.attempt(
            () => checkpointRefusal(cose, checkpointKeys),
            "no-covering-key" as const,
          )
        : "no-covering-key";
    // Two stated log_ids that are not the same string are wrong whether or not
    // the statement could be read. A Bundle with no certificate (an empty
    // History) states only one.
    const differs =
      Object.hasOwn(stated, "log_id") &&
      Object.keys(certificate).length > 0 &&
      !(
        Object.hasOwn(certificate, "log_id") &&
        typeof stated.log_id === "string" &&
        certificate.log_id === stated.log_id
      );
    // The signed header of a later form names its log and key.
    const known =
      refusal === "later-form"
        ? await laterFormIdentity(cose, checkpointKeys)
        : undefined;
    const logDiffers =
      known !== undefined &&
      [stated, certificate].some(
        (copy) =>
          Object.hasOwn(copy, "log_id") && !sameJson(copy.log_id, known.log_id),
      );
    const wrong = [
      ...(differs || logDiffers ? ["checkpoint_field_mismatch:log_id"] : []),
      ...(known !== undefined &&
      Object.hasOwn(stated, "key_id") &&
      !sameJson(stated.key_id, known.key_id)
        ? ["checkpoint_field_mismatch:key_id"]
        : []),
      ...missing,
    ];
    if (notRead(refusal))
      return {
        claim: wrong.length
          ? fail(...wrong)
          : {
              status: "withheld",
              findings: [
                refusal === "later-form"
                  ? LATER_FORM_FINDING
                  : "checkpoint_unverified",
              ],
            },
        ...(refusal === "later-form" ? { laterForm: cose } : {}),
        uncovered: true,
      };
    // The signature holds; only the claims' CBOR key order is wrong (written
    // by checkpointed-local-log (Rust) 0.2.0 and earlier). The copies are
    // still held to the claims cll read from it, so a changed or missing copy
    // is named as such; only when they all match is it the encoding, not
    // damage, that is reported. It is never a passing statement: no signed
    // fields or COSE are returned.
    if (refusal === "claims-not-deterministic") {
      const claims = await computations.attempt(() =>
        orderOnlyClaims(cose, checkpointKeys),
      );
      // Claims that could not be read (a failed hash) show nothing about the
      // copies, so the order is not reported: what is proven wrong still is.
      if (claims === undefined)
        return {
          claim: wrong.length
            ? fail(...wrong)
            : { status: "withheld", findings: ["checkpoint_unverified"] },
          uncovered: true,
        };
      const found = [
        ...checkpointCopyFindings(stated, certificate, claims),
        ...missing,
      ];
      return {
        claim: found.length
          ? fail(...found)
          : fail("checkpoint_claims_not_deterministic"),
      };
    }
    return {
      claim: fail(
        refusal === "malformed"
          ? "checkpoint_signature_malformed"
          : "checkpoint_signature_invalid",
      ),
    };
  }
  const findings = [
    ...checkpointCopyFindings(stated, certificate, signed),
    ...missing,
  ];
  if (findings.length) return { claim: fail(...findings) };
  return { claim: pass(), signed, cose };
}

/**
 * A proof claim with no signed checkpoint behind it: a failure stays a
 * failure; anything else is not shown.
 */
function unanchored(claim: ClaimResult): ClaimResult {
  if (claim.status === "fail") return claim;
  return {
    status: "withheld",
    findings: [...new Set([...claim.findings, "checkpoint_unverified"])],
  };
}

/**
 * Each record's inclusion proof against `rootHex` and `size`, for a
 * producer-selected Bundle. A `non_record_leaves` member makes the
 * certificate invalid: with no range there is no interval for it to cover.
 */
async function selectedMembership(
  bundle: Bundle,
  rootHex: unknown,
  size: unknown,
  logId: unknown,
  computations: Computations,
): Promise<ClaimResult> {
  const certificate = bundle.completeness_certificate;
  const members = object(certificate) ? certificate.memberships : undefined;
  if (
    !object(certificate) ||
    !object(members) ||
    Object.hasOwn(certificate, "non_record_leaves") ||
    certificate.range_root !== rootHex ||
    certificate.log_id !== logId ||
    typeof logId !== "string" ||
    !isHex64(rootHex) ||
    !integer(size)
  )
    return fail("completeness_certificate_invalid");
  const leafFormat = leafFormatOf(certificate);
  if (leafFormat === undefined) return fail(LEAF_FORMAT_INVALID);
  if ((await loadCll()) === undefined)
    return {
      status: "withheld",
      findings: ["membership_verifier_unavailable"],
    };
  const root = hex(rootHex);
  const ids = (Array.isArray(bundle.records) ? bundle.records : [])
    .filter(object)
    .map(capsuleIdOf);
  const findings: string[] = [],
    seen = new Set<number>();
  for (const id of ids) {
    const member = Object.hasOwn(members, id) ? members[id] : undefined;
    const coordinates = object(member) ? member.log_coordinates : undefined;
    if (!object(coordinates)) {
      findings.push(`membership_record_unbound:${id}`);
      continue;
    }
    const seq = coordinates.seq,
      index = coordinates.leaf_index;
    if (
      coordinates.log_id !== logId ||
      !integer(seq) ||
      !integer(index) ||
      seq < 1 ||
      index !== seq - 1 ||
      seen.has(seq)
    ) {
      findings.push(`membership_coordinates_invalid:${id}`);
      continue;
    }
    seen.add(seq);
    const proof = object(member)
      ? parseProof(member.inclusion_proof)
      : undefined;
    if (
      !proof ||
      !isHex64(id) ||
      proof.size !== size ||
      proof.leaf_index !== index ||
      !(await computations.attempt(
        () => verifyProof(leafFormat, root, id, proof, index),
        true,
      ))
    )
      findings.push(`membership_proof_invalid:${id}`);
  }
  for (const id of Object.keys(members).sort(byCodePoint))
    if (!ids.includes(id)) findings.push(`membership_record_unknown:${id}`);
  return findings.length ? fail(...findings) : pass();
}

/**
 * The signed fields of the Bundle's checkpoint when the record `capsuleId` is
 * carried, its identity holds (its `capsule_id` recomputes from its content)
 * and its own membership entry proves it under that signed checkpoint: the
 * entry names the checkpoint's `log_id`, has `leaf_index = seq - 1` and the
 * checkpoint's `mmr_size`, and its proof verifies against the signed root,
 * not a stated one. Undefined otherwise, including when the checkpoint does
 * not verify or no CLL verifier is available.
 *
 * It answers for this one record only: a failure elsewhere in the Bundle
 * does not change it. -03 "Joins" reads a key from it for an unsigned root
 * record (python `bundle.record_logged_under_checkpoint`).
 */
export async function recordLoggedUnderCheckpoint(
  bundle: Bundle,
  capsuleId: unknown,
  checkpointKeys?: readonly TrustedKey[],
): Promise<SignedCheckpointFields | undefined> {
  const keys = snapshotCheckpointKeys(checkpointKeys);
  await requireCheckpointKeySupport(keys);
  const stated = bundle.checkpoint;
  const certificate = bundle.completeness_certificate;
  if (!object(stated) || !object(certificate)) return undefined;
  const computations = new Computations();
  const { claim, signed } = await strictCheckpoint(
    stated,
    certificate,
    keys,
    computations,
  );
  computations.rejectUnless(claim.status === "fail");
  if (claim.status !== "pass" || signed === undefined) return undefined;
  if (!isHex64(capsuleId) || !Array.isArray(bundle.records)) return undefined;
  const record = bundle.records.find(
    (r: unknown) => object(r) && r.capsule_id === capsuleId,
  );
  if (!object(record)) return undefined;
  const identity = await verifyClass1(record as ParsedJson);
  if (!identity.ok || identity.capsuleId !== capsuleId) return undefined;
  const members = certificate.memberships;
  const member =
    object(members) && Object.hasOwn(members, capsuleId)
      ? members[capsuleId]
      : undefined;
  const coordinates = object(member) ? member.log_coordinates : undefined;
  if (!object(coordinates)) return undefined;
  const seq = coordinates.seq,
    index = coordinates.leaf_index;
  const size = signed.mmr_size,
    root = signed.root;
  if (
    coordinates.log_id !== signed.log_id ||
    !integer(seq) ||
    !integer(index) ||
    seq < 1 ||
    index !== seq - 1 ||
    !integer(size) ||
    !isHex64(root)
  )
    return undefined;
  const leafFormat = leafFormatOf(certificate);
  if (leafFormat === undefined) return undefined;
  const proof = parseProof((member as Bundle).inclusion_proof);
  if (proof === undefined || proof.size !== size || proof.leaf_index !== index)
    return undefined;
  try {
    if (!(await verifyProof(leafFormat, hex(root), capsuleId, proof, index)))
      return undefined;
  } catch (error) {
    rethrowComputationFailure(error);
    // Not an answer about the proof: the installed cll cannot check it.
    if (error instanceof CllLeafFormatError) throw error;
    return undefined;
  }
  return signed;
}

/** Each record's `seq` as its membership's `log_coordinates` state it. */
function membershipSeqs(bundle: Bundle): Map<string, number> {
  const certificate = bundle.completeness_certificate;
  const members = object(certificate) ? certificate.memberships : undefined;
  const out = new Map<string, number>();
  if (object(members))
    for (const [id, member] of Object.entries(members)) {
      const coordinates = object(member) ? member.log_coordinates : undefined;
      const seq = object(coordinates) ? coordinates.seq : undefined;
      if (integer(seq)) out.set(id, seq);
    }
  return out;
}
async function collectRecords(
  raw: unknown,
  computations: Computations,
): Promise<{
  records: Map<string, Bundle>;
  results: Record<string, VerificationResult>;
  findings: string[];
}> {
  const records = new Map<string, Bundle>(),
    results: Record<string, VerificationResult> = {},
    findings: string[] = [];
  if (!Array.isArray(raw))
    return { records, results, findings: ["records_malformed"] };
  for (const [index, record] of raw.entries()) {
    if (!object(record)) {
      findings.push(`record_malformed:${index}`);
      continue;
    }
    const id = record.capsule_id;
    if (!isHex64(id)) {
      findings.push(`record_identity_invalid:${index}`);
      continue;
    }
    if (records.has(id)) {
      findings.push(`record_duplicate:${id}`);
      continue;
    }
    const { result, failure } = await verifyClass1Outcome(record as ParsedJson);
    computations.record(failure);
    // Identity not shown either way: the record stays in the graph, so that
    // nothing reads as missing, and gets no result.
    if (
      failure !== undefined &&
      !result.findings.some((finding) => finding.severity === "error")
    ) {
      computations.uncomputedRecords.add(id);
      records.set(id, record);
      continue;
    }
    results[id] = result;
    if (!result.ok || (failure === undefined && result.capsuleId !== id)) {
      findings.push(`record_identity_invalid:${id}`);
      continue;
    }
    records.set(id, record);
  }
  return { records, results, findings };
}
function graph(
  bundle: Bundle,
  records: Map<string, Bundle>,
  recordFindings: readonly string[],
): ClaimResult {
  const findings = [...recordFindings];
  if (
    bundle.bundle_version !== "2" ||
    bundle.bundle_kind !== "evidence-bundle/v2"
  )
    findings.push("bundle_version_or_kind_invalid");
  const root = bundle.root;
  if (!isHex64(root) || !records.has(root))
    return fail(...findings, "root_not_supplied_with_matching_identity");
  const complete = bundle.completeness;
  if (!object(complete)) return fail(...findings, "completeness_malformed");
  const depth = complete.closure_depth ?? 2;
  if (!integer(depth) || depth < 0)
    return fail(...findings, "closure_depth_invalid");
  const missingRaw = complete.missing ?? [];
  if (!Array.isArray(missingRaw) || missingRaw.some((id) => !isHex64(id)))
    return fail(...findings, "missing_malformed");
  const missing = new Set(missingRaw);
  if (missing.size !== missingRaw.length) findings.push("missing_duplicate");
  if (
    complete.records_mode !==
    (missing.size ? "declared_incomplete" : "complete")
  )
    findings.push("records_mode_mismatch");
  // Breadth-first, each target once: a record first reached at its shortest
  // distance already carries the most remaining depth, and the walk stops when
  // no new record is reached, so work is bounded by the supplied records.
  let frontier = [root];
  const visited = new Set([root]),
    dangling = new Set<string>();
  for (let level = 0; level < depth && frontier.length; level += 1) {
    const next: string[] = [];
    for (const source of frontier)
      for (const target of citations(records.get(source)!))
        if (records.has(target)) {
          if (!visited.has(target)) {
            visited.add(target);
            next.push(target);
          }
        } else if (!missing.has(target) && !dangling.has(target)) {
          dangling.add(target);
          findings.push(`citation_dangling:${target}`);
        }
    frontier = next;
  }
  return findings.length
    ? fail(...findings)
    : missing.size
      ? { status: "withheld", findings: ["declared_incomplete"] }
      : pass();
}
function citations(record: Bundle): string[] {
  const targets: string[] = [],
    chain = record.chain;
  if (object(chain) && typeof chain.parent_capsule_id === "string")
    targets.push(chain.parent_capsule_id);
  if (Array.isArray(record.references))
    for (const reference of record.references)
      if (
        object(reference) &&
        reference.type === "agent-action-capsule" &&
        reference.digest_alg === "SHA-256" &&
        typeof reference.digest === "string"
      )
        targets.push(reference.digest);
  return targets;
}
async function completeness(
  bundle: Bundle,
  records: Map<string, Bundle>,
  checkpointKeys: readonly TrustedKey[] | undefined,
  computations: Computations,
): Promise<[ClaimResult, ClaimResult]> {
  if (!object(bundle.completeness_certificate) || !object(bundle.checkpoint)) {
    const absent: ClaimResult = {
      status: "withheld",
      findings: ["completeness_evidence_absent"],
    };
    return [absent, absent];
  }
  const certificate = bundle.completeness_certificate;
  if (
    object(bundle.completeness) &&
    Object.hasOwn(bundle.completeness, "selection")
  ) {
    if (bundle.completeness.selection === SELECTION_PRODUCER_SELECTED)
      return plainSelected(
        bundle,
        bundle.checkpoint,
        checkpointKeys,
        computations,
      );
    // A certificate mode this verifier does not implement: not shown, and
    // never a failure (Bundle -02).
    const unsupported: ClaimResult = {
      status: "withheld",
      findings: [CERTIFICATE_MODE_UNSUPPORTED],
    };
    return [unsupported, unsupported];
  }
  const parsed = parseCertificate(certificate, bundle.checkpoint);
  if (!parsed)
    return [
      fail("completeness_certificate_invalid"),
      fail("completeness_certificate_invalid"),
    ];
  const leafFormat = leafFormatOf(certificate);
  if (leafFormat === undefined)
    return [fail(LEAF_FORMAT_INVALID), fail(LEAF_FORMAT_INVALID)];
  // A well-formed certificate whose MMR proofs cannot be checked without cll:
  // fail closed, never pass, and do not call the certificate invalid.
  if ((await loadCll()) === undefined)
    return [
      fail(COMPLETENESS_VERIFIER_UNAVAILABLE),
      fail(COMPLETENESS_VERIFIER_UNAVAILABLE),
    ];
  if (
    !(await computations.attempt(
      () =>
        rangeValid(
          leafFormat,
          parsed.root,
          parsed.firstSeq,
          parsed.lastSeq,
          certificate,
          parsed.rangeProof,
        ),
      true,
    ))
  )
    return [fail("range_proof_invalid"), fail("range_proof_invalid")];
  const checkpoint = bundle.checkpoint;
  const checkpointStatus = await computations.attempt(
    () =>
      authenticateCheckpoint(
        checkpoint,
        parsed.logId,
        parsed.root,
        parsed.rangeProof.size,
        checkpointKeys,
      ),
    "unchecked" as const,
  );
  if (checkpointStatus === "invalid")
    return [
      fail("checkpoint_authentication_invalid"),
      fail("checkpoint_authentication_invalid"),
    ];
  const { findings, failed } = await memberships(
    leafFormat,
    parsed.root,
    parsed.logId,
    parsed.firstSeq,
    parsed.lastSeq,
    certificate,
    records,
    bundle.completeness,
    parsed.rangeProof.size,
    computations,
  );
  const interval = checkpointClaim(checkpointStatus);
  if (failed) return [interval, fail(...findings)];
  if (findings.length)
    return [
      interval,
      { status: "withheld", findings: [...findings, ...interval.findings] },
    ];
  return [interval, checkpointClaim(checkpointStatus)];
}
type CheckpointStatus = "verified" | "unchecked" | "invalid";
/**
 * What a proof that holds says, by whether its checkpoint was checked. One
 * that was not, signed or not, shows nothing, so a caller that reads only the
 * status does not take it as passed.
 */
function checkpointClaim(
  status: Exclude<CheckpointStatus, "invalid">,
): ClaimResult {
  if (status === "verified") return pass();
  return { status: "withheld", findings: ["checkpoint_unverified"] };
}
/**
 * A producer-selected Bundle without strict mode: no interval to check; each
 * record's own proof against the stated checkpoint, reported as a range
 * Bundle's is when the checkpoint is unchecked.
 */
async function plainSelected(
  bundle: Bundle,
  checkpoint: Bundle,
  checkpointKeys: readonly TrustedKey[] | undefined,
  computations: Computations,
): Promise<[ClaimResult, ClaimResult]> {
  const membership = await selectedMembership(
    bundle,
    checkpoint.root,
    checkpoint.mmr_size,
    checkpoint.log_id,
    computations,
  );
  const status = await computations.attempt(
    () => selectedAuthentication(checkpoint, checkpointKeys),
    "unchecked" as const,
  );
  const interval: ClaimResult = {
    status: "withheld",
    findings: [
      "selection_not_checkable",
      ...(status === "verified" ? [] : ["checkpoint_unverified"]),
    ],
  };
  if (membership.status !== "pass") return [interval, membership];
  if (status === "invalid")
    return [interval, fail("checkpoint_authentication_invalid")];
  return [interval, checkpointClaim(status)];
}

/**
 * Authenticates the stated checkpoint of a producer-selected Bundle; one
 * stating no usable root, log_id or mmr_size cannot be what its signature
 * covers.
 */
async function selectedAuthentication(
  checkpoint: Bundle,
  checkpointKeys?: readonly TrustedKey[],
): Promise<CheckpointStatus> {
  if (!Object.hasOwn(checkpoint, "cose")) return "unchecked";
  const { root, log_id: logId, mmr_size: size } = checkpoint;
  if (
    typeof root !== "string" ||
    !/^[0-9a-fA-F]{64}$/u.test(root) ||
    typeof logId !== "string" ||
    !Number.isSafeInteger(size) ||
    (size as number) < 0
  )
    return "invalid";
  return authenticateCheckpoint(
    checkpoint,
    logId,
    hex(root),
    size as number,
    checkpointKeys,
  );
}

async function authenticateCheckpoint(
  checkpoint: Bundle,
  logId: string,
  root: Uint8Array,
  size: number,
  checkpointKeys?: readonly TrustedKey[],
): Promise<CheckpointStatus> {
  if (!Object.hasOwn(checkpoint, "cose")) return "unchecked";
  if (
    typeof checkpoint.cose !== "string" ||
    !/^[A-Za-z0-9_-]*$/u.test(checkpoint.cose)
  )
    return "invalid";
  // Without cll's COSE checkpoint authenticator, a present checkpoint cannot
  // be checked here: that is not evidence its signature is bad.
  const checkpointMetadata = await loadCheckpointMetadata();
  if (!checkpointMetadata) return "unchecked";
  try {
    const cose = base64UrlDecode(checkpoint.cose);
    const metadata = await peerCall("checkpoint hash", () =>
      checkpointMetadata(cose, checkpointKeys),
    );
    // A checkpoint no key covers, or of a later form, was not checked; the
    // signed header of the second still names its log.
    if (
      metadata === undefined &&
      notRead(await checkpointRefusal(cose, checkpointKeys))
    ) {
      const known = await laterFormIdentity(cose, checkpointKeys);
      return known === undefined || known.log_id === logId
        ? "unchecked"
        : "invalid";
    }
    return metadata &&
      metadata.logId === logId &&
      metadata.size === BigInt(size) &&
      metadata.root ===
        Array.from(root, (byte) => byte.toString(16).padStart(2, "0")).join("")
      ? "verified"
      : "invalid";
  } catch (error) {
    rethrowComputationFailure(error);
    return "invalid";
  }
}
function parseCertificate(
  certificate: Bundle,
  checkpoint: Bundle,
):
  | {
      root: Uint8Array;
      logId: string;
      firstSeq: number;
      lastSeq: number;
      rangeProof: {
        fromSeq: number;
        toSeq: number;
        size: number;
        fromIndex: number;
        toIndex: number;
        proof: MmrRangeProof;
      };
    }
  | undefined {
  const logId = certificate.log_id,
    rootHex = certificate.range_root,
    firstSeq = certificate.first_seq,
    lastSeq = certificate.last_seq;
  if (
    typeof logId !== "string" ||
    !isHex64(rootHex) ||
    !integer(firstSeq) ||
    !integer(lastSeq) ||
    firstSeq < 1 ||
    lastSeq < firstSeq ||
    checkpoint.root !== rootHex
  )
    return undefined;
  const range = parseRangeProof(certificate.range_proof);
  if (!range || checkpoint.mmr_size !== range.size) return undefined;
  const { fromSeq, toSeq, size, fromIndex, toIndex, witness } = range;
  return {
    root: hex(rootHex),
    logId,
    firstSeq,
    lastSeq,
    // The cert carries the index-shaped range proof (no v/kind); build the core
    // MmrRangeProof (v=1, kind="range") the verifier consumes.
    rangeProof: {
      fromSeq,
      toSeq,
      size,
      fromIndex,
      toIndex,
      proof: {
        v: 1,
        kind: "range",
        size,
        from_index: fromIndex,
        to_index: toIndex,
        witness,
      },
    },
  };
}
/** A certificate's `range_proof` members, or undefined when malformed. */
function parseRangeProof(raw: unknown):
  | {
      fromSeq: number;
      toSeq: number;
      size: number;
      fromIndex: number;
      toIndex: number;
      witness: string[];
    }
  | undefined {
  const range = object(raw) ? raw : undefined,
    fromSeq = range?.from_seq,
    toSeq = range?.to_seq,
    size = range?.size,
    fromIndex = range?.from_index,
    toIndex = range?.to_index,
    witness = range?.witness;
  if (
    !integer(fromSeq) ||
    !integer(toSeq) ||
    !integer(size) ||
    !integer(fromIndex) ||
    !integer(toIndex) ||
    fromSeq < 1 ||
    toSeq < fromSeq ||
    size < 0 ||
    fromIndex < 0 ||
    toIndex < fromIndex ||
    !Array.isArray(witness) ||
    !witness.every(isHex64)
  )
    return undefined;
  return { fromSeq, toSeq, size, fromIndex, toIndex, witness };
}
async function rangeValid(
  leafFormat: LeafFormat,
  root: Uint8Array,
  first: number,
  last: number,
  certificate: Bundle,
  proof: {
    fromSeq: number;
    toSeq: number;
    size: number;
    fromIndex: number;
    toIndex: number;
    proof: MmrRangeProof;
  },
): Promise<boolean> {
  // CLL #13 per-record range membership: every leaf in [first, last] takes part
  // via the ordered body_digests + witness, so an altered/deleted/replaced
  // interior leaf is caught, not just the two endpoints.
  // The interval must end at the checkpointed tip: leafCount(size) === last.
  // CLL's index-level verify_range enforces this (the Python verifier uses it);
  // the core verifyRange does not, so bind it here or a sub-tip range would let
  // records after `last` be silently omitted.
  const { leafCount, verifyRange } = await requireCllForLeaf(
    "verifying a completeness range proof",
    leafFormat,
  );
  const leaves = leafCount(BigInt(proof.size));
  const raw = certificate.body_digests;
  if (
    leaves === undefined ||
    leaves !== BigInt(last) ||
    proof.fromSeq !== first ||
    proof.toSeq !== last ||
    proof.fromIndex !== first - 1 ||
    proof.toIndex !== last - 1 ||
    !Array.isArray(raw) ||
    raw.length !== last - first + 1 ||
    !raw.every(isHex64)
  )
    return false;
  return peerCall("range proof hash", () =>
    verifyRange(
      root,
      BigInt(proof.size),
      BigInt(proof.fromIndex),
      BigInt(proof.toIndex),
      raw.map(hex),
      proof.proof,
      leafFormat,
    ),
  );
}
/**
 * Per-record membership over `[first, last]`: every finding in report order
 * (the records' array order, so of two records stating one `seq` the first
 * holds it, then membership entries naming no record, sorted by id),
 * and whether any of them fails the claim (the others are
 * `non_record_leaf_type_unsupported`, which withhold it). Every seq of the
 * interval is a record's membership, a non-record leaf, or
 * `membership_record_missing`.
 */
async function memberships(
  leafFormat: LeafFormat,
  root: Uint8Array,
  logId: string,
  first: number,
  last: number,
  certificate: Bundle,
  records: Map<string, Bundle>,
  completeness: unknown,
  checkpointSize: number,
  computations: Computations,
): Promise<{ findings: string[]; failed: boolean }> {
  const raw = certificate.memberships;
  if (!object(raw)) return { findings: ["memberships_absent"], failed: true };
  const bySequence = new Set<number>(),
    boundRecords = new Set<string>(),
    findings: string[] = [];
  // `records` iterates in the Bundle's array order, never the order the
  // `memberships` object happens to list its members in.
  const ids = [
    ...[...records.keys()].filter((id) => Object.hasOwn(raw, id)),
    ...Object.keys(raw)
      .filter((id) => !records.has(id))
      .sort(byCodePoint),
  ];
  for (const id of ids) {
    const member = raw[id];
    if (!records.has(id) || !object(member)) {
      findings.push(`membership_record_unknown:${id}`);
      continue;
    }
    const coordinates = object(member.log_coordinates)
      ? member.log_coordinates
      : undefined;
    if (!coordinates) {
      findings.push(`membership_coordinates_missing:${id}`);
      continue;
    }
    const seq = coordinates.seq,
      leaf = coordinates.leaf_index;
    if (
      coordinates.log_id !== logId ||
      !integer(seq) ||
      !integer(leaf) ||
      seq < first ||
      seq > last ||
      leaf !== seq - 1
    ) {
      findings.push(`membership_coordinates_invalid:${id}`);
      continue;
    }
    if (bySequence.has(seq)) {
      findings.push(`membership_seq_duplicate:${seq}`);
      continue;
    }
    bySequence.add(seq);
    boundRecords.add(id);
    const proof = parseProof(member.inclusion_proof);
    if (
      !proof ||
      proof.leaf_index !== leaf ||
      proof.size !== checkpointSize ||
      !(await computations.attempt(
        () => verifyProof(leafFormat, root, id, proof, leaf),
        true,
      ))
    )
      findings.push(`membership_proof_invalid:${id}`);
  }
  let leafSeqs = new Set<number>(),
    unsupported = 0;
  if (Object.hasOwn(certificate, "non_record_leaves")) {
    const leaves = await nonRecordLeaves(
      certificate.non_record_leaves,
      first,
      last,
      certificate.body_digests,
      statedSeqs(raw),
      computations,
    );
    findings.push(...leaves.findings);
    leafSeqs = leaves.accounted;
    unsupported = leaves.findings.filter((f) =>
      f.startsWith(UNSUPPORTED_LEAF),
    ).length;
  }
  for (let seq = first; seq <= last; seq += 1)
    if (!bySequence.has(seq) && !leafSeqs.has(seq))
      findings.push(`membership_record_missing:${seq}`);
  const declaredMissing =
    object(completeness) && Array.isArray(completeness.missing)
      ? new Set(completeness.missing.filter(isHex64))
      : new Set<string>();
  for (const id of records.keys())
    if (!boundRecords.has(id) && !declaredMissing.has(id))
      findings.push(`membership_record_unbound:${id}`);
  return { findings, failed: findings.length > unsupported };
}
const UNSUPPORTED_LEAF = "non_record_leaf_type_unsupported:";
// The one non-record leaf type a range can carry (Bundle -02, Evidence Layer
// padding), and the exact members of its content, sorted: they are compared
// with the content's sorted names.
const PADDING = "padding";
const PADDING_MEMBERS = [
  "capsule_id",
  "epistemic_type",
  "record_type",
  "store_nonce",
];
/**
 * Every seq a `memberships` entry states in `log_coordinates`, whatever else
 * is wrong with the entry: a non-record leaf may not claim one.
 */
function statedSeqs(members: Bundle): Set<number> {
  const out = new Set<number>();
  for (const member of Object.values(members)) {
    const coordinates = object(member) ? member.log_coordinates : undefined;
    const seq = object(coordinates) ? coordinates.seq : undefined;
    if (integer(seq)) out.add(seq);
  }
  return out;
}
/**
 * Check `completeness_certificate.non_record_leaves` (Bundle -02): the
 * findings in element order and the seqs the member accounts for. Every
 * finding fails the claim except `non_record_leaf_type_unsupported:<seq>`. An
 * element whose `seq` is valid accounts for that seq whatever else it fails,
 * so the seq is never also reported missing. `bodyDigests` has already been
 * checked by the range proof.
 */
async function nonRecordLeaves(
  raw: unknown,
  first: number,
  last: number,
  bodyDigests: unknown,
  recordSeqs: Set<number>,
  computations: Computations,
): Promise<{ findings: string[]; accounted: Set<number> }> {
  const accounted = new Set<number>();
  if (!Array.isArray(raw))
    return { findings: ["non_record_leaves_malformed"], accounted };
  const digests = Array.isArray(bodyDigests) ? bodyDigests : [];
  const findings: string[] = [];
  for (const [index, element] of raw.entries()) {
    if (!object(element)) {
      findings.push(`non_record_leaf_element_invalid:${index}`);
      continue;
    }
    const seq = element.seq;
    if (
      !integer(seq) ||
      seq < first ||
      seq > last ||
      recordSeqs.has(seq) ||
      accounted.has(seq)
    ) {
      findings.push(`non_record_leaf_seq_invalid:${index}`);
      continue;
    }
    accounted.add(seq);
    const content = element.content;
    const recordType = object(content) ? content.record_type : undefined;
    if (!object(content) || typeof recordType !== "string") {
      // Includes an element that carries a digest in place of content.
      findings.push(`non_record_leaf_malformed:${seq}`);
      continue;
    }
    if (recordType !== PADDING) {
      findings.push(`${UNSUPPORTED_LEAF}${seq}`);
      continue;
    }
    const names = Object.keys(content).sort();
    if (
      names.length !== PADDING_MEMBERS.length ||
      names.some((name, i) => name !== PADDING_MEMBERS[i]) ||
      content.epistemic_type !== "producer_claim" ||
      !isHex64(content.store_nonce) ||
      !isHex64(content.capsule_id)
    ) {
      findings.push(`non_record_leaf_malformed:${seq}`);
      continue;
    }
    const leaf = await computations.attempt(() => paddingLeaf(content));
    if (
      leaf !== undefined &&
      (leaf !== content.capsule_id || leaf !== digests[seq - first])
    )
      findings.push(`non_record_leaf_mismatch:${seq}`);
  }
  return { findings, accounted };
}
/** A padding record's leaf: JSON-DIGEST of its content without `capsule_id`. */
async function paddingLeaf(content: Bundle): Promise<string> {
  return jsonDigest(
    Object.fromEntries(
      Object.entries(content).filter(([name]) => name !== "capsule_id"),
    ),
  );
}
async function disclosures(
  raw: unknown,
  records: Map<string, Bundle>,
  computations: Computations,
): Promise<DisclosureResult[]> {
  if (raw === undefined) raw = {};
  if (!object(raw))
    return [{ capsuleId: "", member: "", status: DISCLOSURE_MISMATCH }];
  const findings: DisclosureResult[] = [];
  for (const [id, record] of [...records.entries()].sort(([a], [b]) =>
    a.localeCompare(b),
  )) {
    if (Object.hasOwn(raw, id) && !object(raw[id])) continue;
    const supplied = object(raw[id]) ? raw[id] : {};
    for (const [member, path] of Object.entries(disclosureEligibleFields))
      if (
        !Object.hasOwn(supplied, member) &&
        typeof resolveDisclosurePath(record as ParsedJson, path) === "string"
      )
        findings.push({ capsuleId: id, member, status: "withheld" });
  }
  for (const id of Object.keys(raw).sort()) {
    const members = raw[id],
      record = records.get(id);
    if (!object(members) || !record) {
      findings.push({ capsuleId: id, member: "", status: DISCLOSURE_MISMATCH });
      continue;
    }
    for (const member of Object.keys(members).sort()) {
      // Own members only: a disclosure named `constructor` or `__proto__` is
      // an ineligible field, not a lookup on the registry object's prototype.
      const path = Object.hasOwn(disclosureEligibleFields, member)
        ? disclosureEligibleFields[
            member as keyof typeof disclosureEligibleFields
          ]
        : undefined;
      if (!path) {
        findings.push({
          capsuleId: id,
          member,
          status: DISCLOSURE_INELIGIBLE_FIELD,
        });
        continue;
      }
      const committed = resolveDisclosurePath(record as ParsedJson, path);
      if (!isHex64(committed)) {
        findings.push({
          capsuleId: id,
          member,
          status: DISCLOSURE_NO_COMMITTED_DIGEST,
        });
        continue;
      }
      const mark = commitmentMark(record, member);
      if (
        mark !== undefined &&
        (mark !== COMMITMENT_SALTED_PAIR || !isSaltedPair(members[member]))
      ) {
        findings.push({
          capsuleId: id,
          member,
          ...(mark === COMMITMENT_SALTED_PAIR
            ? { status: DISCLOSURE_MISMATCH }
            : { status: DISCLOSURE_UNCHECKED, mark: shownMark(mark) }),
        });
        continue;
      }
      let status: string | undefined = DISCLOSURE_MISMATCH;
      try {
        status = await computations.attempt(async () =>
          (await jsonDigest(members[member])) === committed
            ? DISCLOSURE_MATCH
            : DISCLOSURE_MISMATCH,
        );
      } catch {
        /* mismatch */
      }
      // A member whose digest failed was not compared: it gets no finding.
      if (status === undefined) continue;
      findings.push({ capsuleId: id, member, status });
    }
  }
  return findings;
}
async function extensions(
  bundle: Bundle,
  covered: boolean,
  options: VerifyBundleOptions,
  computations: Computations,
): Promise<ExtensionResult[]> {
  const raw = bundle.extensions;
  if (!object(raw)) return [];
  const results: ExtensionResult[] = [];
  for (const kind of Object.keys(raw).sort()) {
    const interpreter = extensionInterpreter(kind, bundle);
    // composed/v1 is verified here, its member bundles recursively by this
    // same verifier (go/bundle/bundle.go extensions -> VerifyComposed).
    const verified =
      kind === COMPOSED_KIND
        ? await computations.attempt(() =>
            verifyComposed(
              raw[kind],
              (member) => verifyBundle(member, { ...options, strict: false }),
              {
                candidateKeys: options.candidateKeys ?? [],
                ...(options.checkpointKeys === undefined
                  ? {}
                  : { checkpointKeys: options.checkpointKeys }),
                controllerBindings: options.controllerBindings ?? [],
                bindingRevocations: options.bindingRevocations ?? [],
                ...(options.refusalSignature === undefined
                  ? {}
                  : { refusalSignature: options.refusalSignature }),
                ...(options.responseSignature === undefined
                  ? {}
                  : { responseSignature: options.responseSignature }),
              },
            ),
          )
        : undefined;
    const composed = verified === undefined ? {} : { composed: verified };
    results.push(
      interpreter === undefined
        ? {
            kind,
            status: "uninterpreted",
            integrityCovered: covered,
            ...composed,
          }
        : {
            kind,
            status: "interpreted",
            interpreter,
            integrityCovered: covered,
            ...composed,
          },
    );
  }
  return results;
}

/**
 * Everything a presentation builder may read about a bundle, built ONCE from
 * one `verifyBundle` run. Builders never re-resolve a disclosure: a payload
 * reaches them only through `resolvedDisclosures`, which is derived from the
 * verifier's own `verification.disclosures`, so a member the verifier
 * classified as a mismatch (or one it never classified, because its record
 * failed identity) can never be read as a payload.
 *
 * Only {@link buildVerifiedBundleContext} makes one; a hand-built object of
 * the same shape is not a context and is treated as a raw bundle.
 *
 * A context is effectively immutable. It is built over the library's own
 * copy of the bundle, and its whole object graph (the bundle copy, the
 * verification result, `resolvedDisclosures`, `records`, `recordIndex`,
 * `countersignatures`, `countersigners`, `extensions` and `completeness`) is
 * frozen before it is returned. The two maps are read-only views with no
 * mutating methods. A builder that tries to change any part of it throws (in
 * strict mode, which every ES module is) and the next reader sees the
 * original. The caller's own bundle and countersigner list are copied, never
 * frozen.
 */
export interface VerifiedBundleContext {
  /** A frozen copy of the bundle as supplied. */
  readonly bundle: unknown;
  /** `bundle.root` when it is a string. */
  readonly root: string | undefined;
  /** The one verification run every builder shares. */
  readonly verification: BundleVerificationResult;
  /**
   * The strict checks and verdict over the same bytes, computed from
   * `verification` (`verifyBundle`'s `strict`, with no witness directory
   * and unsigned records allowed). Undefined where this runtime has no
   * Ed25519, so no verdict can be reached; that is never a failure. The
   * verdict is what a page states; whether it shows records is
   * `verification`'s alone.
   */
  readonly strict: StrictBundleResult | undefined;
  /**
   * capsule_id -> both disclosable members, resolved from
   * `verification.disclosures`: `disclosed` (carrying the supplied value)
   * only for a `disclosure_match`; `disclosure_mismatch` for a mismatch, a
   * member with no committed digest, or a record whose `disclosures` entry is
   * not an object; `withheld` otherwise. One entry per
   * record in `records`.
   */
  readonly resolvedDisclosures: ReadonlyMap<
    string,
    Readonly<Record<DisclosureField, DisclosureResolution>>
  >;
  /**
   * The records whose identity the verifier accepted, in bundle order. A
   * record's capsule_id is the digest every agent-action-capsule reference
   * cites it by, so `recordIndex` is the index by id and by digest alike.
   */
  readonly records: readonly RecordWithId[];
  readonly recordIndex: ReadonlyMap<string, RecordWithId>;
  /** The verifier's countersignature results (each `unverified` at this layer). */
  readonly countersignatures: readonly CountersignatureResult[];
  /**
   * The caller's countersigner source, the only thing that ever puts a
   * name to a countersigner's key; a name claims no independence. Never read
   * from the bundle.
   */
  readonly countersigners: CountersignerSource | undefined;
  /** The verifier's extension results. */
  readonly extensions: readonly ExtensionResult[];
  readonly completeness: {
    readonly graphClosure: ClaimResult;
    readonly intervalCoverage: ClaimResult;
    readonly perRecordMembership: ClaimResult;
    /**
     * `completeness_certificate.memberships` as supplied (or empty): the log
     * coordinates builders display beside a record.
     */
    readonly memberships: ObjectValue;
  };
}

export interface VerifiedBundleContextOptions {
  /**
   * The caller's COSE_Key public keys for ML-DSA records, as in
   * {@link VerifyBundleOptions.candidateKeys}. Without the key, a well-formed
   * ML-DSA envelope whose `key_id` could name the key its `kid` names is
   * `unchecked` (otherwise `invalid`). A builder handed a raw bundle has no
   * keys: build the context first and pass it on.
   */
  readonly candidateKeys?: readonly CoseKey[];
  /**
   * The keys the caller trusts to sign checkpoints, as in
   * {@link VerifyBundleOptions.checkpointKeys}. Given, empty included, a
   * checkpoint verifies only under a key trusted for its log; an ML-DSA
   * checkpoint needs its key here. A browser build verifies under the keys
   * its CLL entry takes (Ed25519, ML-DSA-65 and ML-DSA-87 as of CLL 0.7.0).
   * A checkpoint no key covers reads as unverified, not as failed. A builder
   * handed a raw bundle has no keys: build the context first and pass it on.
   */
  readonly checkpointKeys?: readonly TrustedKey[];
  readonly countersigners?: CountersignerSource;
  /**
   * The witness directory the strict check reads receipts under: those in
   * `checkpoint.witnesses` and those over a parent log's checkpoint
   * (`parent-log-witness/v1`). Without one no witness is trusted and every
   * receipt is `withheld`, so a page never shows a checkpoint as witnessed.
   */
  readonly witnessDirectory?: unknown;
}

const contexts = new WeakSet<object>();

/**
 * A read-only view over a map the context owns. `Object.freeze` does not stop
 * `Map.prototype.set`, so the context never hands out the `Map` itself: the
 * view exposes only the reading half of the interface and holds the map in a
 * private field.
 */
class ReadonlyMapView<K, V> implements ReadonlyMap<K, V> {
  readonly #map: ReadonlyMap<K, V>;
  constructor(map: ReadonlyMap<K, V>) {
    this.#map = map;
    Object.freeze(this);
  }
  get size(): number {
    return this.#map.size;
  }
  get(key: K): V | undefined {
    return this.#map.get(key);
  }
  has(key: K): boolean {
    return this.#map.has(key);
  }
  forEach(
    callback: (value: V, key: K, map: ReadonlyMap<K, V>) => void,
    thisArg?: unknown,
  ): void {
    this.#map.forEach((value, key) => callback.call(thisArg, value, key, this));
  }
  entries(): MapIterator<[K, V]> {
    return this.#map.entries();
  }
  keys(): MapIterator<K> {
    return this.#map.keys();
  }
  values(): MapIterator<V> {
    return this.#map.values();
  }
  [Symbol.iterator](): MapIterator<[K, V]> {
    return this.#map.entries();
  }
}
Object.freeze(ReadonlyMapView.prototype);

const plain = (value: object): boolean => {
  const prototype: unknown = Object.getPrototypeOf(value);
  return (
    Array.isArray(value) || prototype === Object.prototype || prototype === null
  );
};

/**
 * A structural copy of JSON-shaped input: arrays (by index, re-reading
 * `length` each step) and plain objects (own enumerable string keys, each
 * read once) are copied, primitives are kept. Every reader verifies and reads
 * the copy, so an array's own iterator, which JSON never carries, is not
 * consulted. Keys are
 * defined, not assigned, so a parsed `__proto__` member stays a member. Any
 * other object is kept by reference and left as it is. Iterative, so input
 * nested beyond the stack is copied and then refused by the verifier, never
 * raised as a RangeError (#360).
 */
function ownedCopy<T>(value: T): T {
  const seen = new Map<object, unknown>();
  // One frame per container being copied, depth first: a member's subtree
  // is copied before the next member is read, so every value, getters
  // included, is read in the order the recursive copy read it.
  type Frame =
    | {
        readonly source: readonly unknown[];
        readonly out: unknown[];
        index: number;
      }
    | {
        readonly source: Record<string, unknown>;
        readonly out: Record<string, unknown>;
        readonly keys: readonly string[];
        index: number;
      };
  const frames: Frame[] = [];
  // The copy of `input`, opening a frame for a container not yet copied.
  const copyOf = (input: unknown): unknown => {
    if (input === null || typeof input !== "object" || !plain(input))
      return input;
    const done = seen.get(input);
    if (done !== undefined) return done;
    if (Array.isArray(input)) {
      const out: unknown[] = [];
      seen.set(input, out);
      frames.push({ source: input, out, index: 0 });
      return out;
    }
    const out: Record<string, unknown> = {};
    seen.set(input, out);
    frames.push({
      source: input as Record<string, unknown>,
      out,
      keys: Object.keys(input),
      index: 0,
    });
    return out;
  };
  const root = copyOf(value);
  while (frames.length > 0) {
    const frame = frames[frames.length - 1]!;
    if ("keys" in frame) {
      if (frame.index === frame.keys.length) {
        frames.pop();
        continue;
      }
      const key = frame.keys[frame.index++]!;
      Object.defineProperty(frame.out, key, {
        value: copyOf(frame.source[key]),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    } else {
      if (frame.index >= frame.source.length) {
        frames.pop();
        continue;
      }
      frame.out.push(copyOf(frame.source[frame.index++]));
    }
  }
  return root as T;
}

/**
 * Freeze an object graph the context owns: arrays and plain objects,
 * through data properties (accessors are never invoked). A
 * {@link ReadonlyMapView} freezes itself and its entries are frozen through
 * it. Iterative, like {@link ownedCopy}.
 */
function deepFreeze<T>(value: T): T {
  const seen = new WeakSet<object>();
  const pending: unknown[] = [value];
  while (pending.length > 0) {
    const next = pending.pop();
    if (next === null || typeof next !== "object" || seen.has(next)) continue;
    seen.add(next);
    if (next instanceof ReadonlyMapView) {
      for (const [key, entry] of next as ReadonlyMapView<unknown, unknown>)
        pending.push(key, entry);
      continue;
    }
    if (!plain(next)) continue;
    Object.freeze(next);
    for (const descriptor of Object.values(
      Object.getOwnPropertyDescriptors(next),
    ))
      if ("value" in descriptor) pending.push(descriptor.value);
  }
  return value;
}

/**
 * The plain result as the viewer reads it. When the strict checks refuse the
 * Bundle (`strict.refusals`), the result carries the strict one, so the gate
 * ({@link bundleVerified}) is false for it; its claims keep their readings.
 */
function readForViewer(
  bundle: unknown,
  plain: BundleVerificationResult,
  strict: StrictBundleVerificationResult | undefined,
): BundleVerificationResult {
  const selection = readSelection(bundle, plain, strict);
  // A block the strict reading applied is shown as applied.
  const applied = strict?.extensions.find(
    (extension) => extension.kind === RECORD_KEYS_V1,
  );
  const read =
    applied === undefined
      ? selection
      : {
          ...selection,
          extensions: selection.extensions.map((extension) =>
            extension.kind === RECORD_KEYS_V1 ? applied : extension,
          ),
        };
  return strict !== undefined && strict.strict.refusals.length > 0
    ? { ...read, strict: strict.strict }
    : read;
}

/**
 * The claims as the viewer reads them. When the strict checks read the
 * Bundle as a producer selection (`interval_coverage` carries
 * `selection_not_checkable`) and do not refuse it, the viewer reads
 * interval coverage and per-record membership as they do, so the page, its
 * render gate and its check lists agree with the strict verdict (#361).
 * Every other claim is the plain one.
 *
 * Since Bundle -02 the plain checks also read a selection, each proof against
 * the stated checkpoint. A page shows a selection only on the strict reading:
 * one the strict checks call INVALID, or that a page without Ed25519 cannot
 * check strictly, keeps its plain claims with per-record membership failed,
 * so the page refuses it as it did before -02. Where the page cannot check
 * strictly and the checkpoint was not checked either, nothing is known to be
 * wrong: per-record membership is withheld as
 * `selection_not_checked_here` instead of failed.
 *
 * A Bundle the strict checks refuse (`strict.refusals`) is already refused by
 * the gate, so per-record membership whose proofs hold keeps its plain
 * reading and is not listed as failed beside what did fail (#917).
 */
function readSelection(
  bundle: unknown,
  plain: BundleVerificationResult,
  strict: StrictBundleVerificationResult | undefined,
): BundleVerificationResult {
  if (
    strict !== undefined &&
    strict.strict.refusals.length === 0 &&
    isProducerSelection(strict)
  )
    return {
      ...plain,
      intervalCoverage: strict.intervalCoverage,
      perRecordMembership: strict.perRecordMembership,
    };
  const refusals = strict?.strict.refusals ?? [];
  if (
    refusals.length > 0 &&
    !refusals.includes("per_record_membership") &&
    plain.perRecordMembership.status !== "fail"
  )
    return plain;
  if (
    strict === undefined &&
    isProducerSelection(plain) &&
    plain.perRecordMembership.status !== "fail" &&
    plain.perRecordMembership.findings.includes("checkpoint_unverified")
  )
    return {
      ...plain,
      perRecordMembership: {
        status: "withheld",
        findings: [SELECTION_NOT_CHECKED_HERE],
      },
    };
  // A signed checkpoint nobody checked is shown only when nothing else failed,
  // whatever the failure is. An unsigned one keeps what its proofs gave: a
  // refusal, or the failed claim itself, closes both gates.
  const rejectedUnchecked =
    object(bundle) &&
    object(bundle.checkpoint) &&
    Object.hasOwn(bundle.checkpoint, "cose") &&
    plain.intervalCoverage.status === "withheld" &&
    plain.intervalCoverage.findings.includes("checkpoint_unverified") &&
    (strict === undefined
      ? plain.perRecordMembership.status === "fail"
      : refusals.length > 0);
  return isProducerSelection(plain) || rejectedUnchecked
    ? {
        ...plain,
        // No findings: the page's gate never reads this failure as records
        // the certificate left unbound (membershipProvenOrUnbound).
        perRecordMembership: { status: "fail", findings: [] },
      }
    : plain;
}

/** A producer selection this page cannot check strictly, and so holds back. */
export const SELECTION_NOT_CHECKED_HERE = "selection_not_checked_here";

/**
 * True when `result` reads its Bundle as a producer selection: the strict
 * checks' interval coverage, or a context's (`readSelection`), is not
 * checkable for it.
 */
export function isProducerSelection(result: BundleVerificationResult): boolean {
  return (
    result.intervalCoverage.status === "withheld" &&
    result.intervalCoverage.findings.includes(SELECTION_NOT_CHECKABLE)
  );
}

/** True only for a context {@link buildVerifiedBundleContext} made. */
export function isVerifiedBundleContext(
  value: unknown,
): value is VerifiedBundleContext {
  return object(value) && contexts.has(value);
}

const unchecked = (mark: unknown): DisclosureResolution =>
  Object.freeze({
    state: "disclosure_unchecked",
    note: notCheckedText(mark),
  });
const withheldUnknown = (mark: unknown): DisclosureResolution =>
  Object.freeze({ state: "withheld", note: withheldUnknownText(mark) });
const WITHHELD: DisclosureResolution = Object.freeze({ state: "withheld" });
const MISMATCHED: DisclosureResolution = Object.freeze({
  state: "disclosure_mismatch",
});

/** Verify `bundle` once and carry the result every builder reads. */
export async function buildVerifiedBundleContext(
  bundle: unknown,
  options: VerifiedBundleContextOptions = {},
): Promise<VerifiedBundleContext> {
  // Verify the library's own frozen copy, so the bytes verified are the
  // bytes every builder reads and nothing (the caller included) can change
  // them afterwards.
  const owned = deepFreeze(ownedCopy(bundle));
  const candidateKeys = snapshotKeys(options.candidateKeys);
  const checkpointKeys = checkpointKeyOption(options.checkpointKeys);
  await requireCheckpointKeySupport(checkpointKeys.checkpointKeys);
  // Every check hashes; with no SHA-256 there is no result (verifyBundle).
  if (digestCapability() === "none") throw new Sha256UnavailableError();
  // Settles ed25519Available() for every reader of this context.
  const computations = new Computations();
  const ed25519 = await computations.attempt(probeEd25519, true);
  const { plain, strict } = await verifyPlainAndStrict(
    owned,
    {
      strict: ed25519,
      candidateKeys,
      ...checkpointKeys,
      ...(options.witnessDirectory === undefined
        ? {}
        : {
            witnessDirectory: deepFreeze(ownedCopy(options.witnessDirectory)),
          }),
    },
    computations,
  );
  // As verifyBundle: a context over a failed computation only says "wrong".
  computations.rejectUnless(
    strict === undefined
      ? provenWrong(plain)
      : strict.strict.verdict === "INVALID",
  );
  return contextFrom(
    owned,
    readForViewer(owned, plain, strict),
    strict?.strict,
    options.countersigners === undefined
      ? undefined
      : deepFreeze(ownedCopy(options.countersigners)),
    undefined,
    await acceptedDuplicates(owned),
  );
}

/**
 * For each capsule_id the bundle lists more than once, the instance the
 * verifier accepted: the first whose own identity verifies under that id, as
 * `collectRecords` decides. `capsuleResults` keeps one result per id, so it
 * cannot say which instance that was; without this the context would index
 * a failed first copy in place of the record that verified (#764).
 */
async function acceptedDuplicates(
  bundle: unknown,
): Promise<ReadonlyMap<string, unknown>> {
  const accepted = new Map<string, unknown>();
  if (!object(bundle) || !Array.isArray(bundle.records)) return accepted;
  const count = new Map<string, number>();
  for (const record of bundle.records)
    if (object(record) && isHex64(record.capsule_id))
      count.set(record.capsule_id, (count.get(record.capsule_id) ?? 0) + 1);
  for (const record of bundle.records) {
    if (!object(record) || !isHex64(record.capsule_id)) continue;
    const id = record.capsule_id;
    if ((count.get(id) ?? 0) < 2 || accepted.has(id)) continue;
    const result = await verifyClass1(record as ParsedJson);
    if (result.ok && result.capsuleId === id) accepted.set(id, record);
  }
  return accepted;
}

/**
 * `input` itself when it is already a context, else a fresh context over it.
 * The single entry every builder's legacy `(bundle)` signature goes through.
 */
export async function verifiedBundleContext(
  input: unknown,
): Promise<VerifiedBundleContext> {
  return isVerifiedBundleContext(input)
    ? input
    : buildVerifiedBundleContext(input);
}

/** The same context with a different countersigner source. */
export function withCountersigners(
  context: VerifiedBundleContext,
  countersigners: CountersignerSource | undefined,
): VerifiedBundleContext {
  return contextFrom(
    context.bundle,
    context.verification,
    context.strict,
    countersigners === undefined
      ? undefined
      : deepFreeze(ownedCopy(countersigners)),
    context,
  );
}

function contextFrom(
  bundle: unknown,
  verification: BundleVerificationResult,
  strict: StrictBundleResult | undefined,
  countersigners: CountersignerSource | undefined,
  reuse?: VerifiedBundleContext,
  accepted: ReadonlyMap<string, unknown> = new Map(),
): VerifiedBundleContext {
  let records: readonly RecordWithId[],
    recordIndex: ReadonlyMap<string, RecordWithId>,
    resolvedDisclosures: VerifiedBundleContext["resolvedDisclosures"];
  if (reuse !== undefined) {
    ({ records, recordIndex, resolvedDisclosures } = reuse);
  } else {
    const index = new Map<string, RecordWithId>();
    if (object(bundle) && Array.isArray(bundle.records))
      for (const record of bundle.records)
        if (
          object(record) &&
          typeof record.capsule_id === "string" &&
          !index.has(record.capsule_id) &&
          (accepted.get(record.capsule_id) ?? record) === record &&
          verification.capsuleResults[record.capsule_id]?.ok === true &&
          verification.capsuleResults[record.capsule_id]?.capsuleId ===
            record.capsule_id
        )
          index.set(record.capsule_id, record as RecordWithId);
    records = Object.freeze([...index.values()]);
    recordIndex = new ReadonlyMapView(index);
    resolvedDisclosures = resolveFromVerification(
      bundle,
      verification.disclosures,
      index,
    );
  }
  const certificate = object(bundle)
    ? bundle.completeness_certificate
    : undefined;
  deepFreeze(verification);
  const context: VerifiedBundleContext = deepFreeze({
    bundle,
    root:
      object(bundle) && typeof bundle.root === "string"
        ? bundle.root
        : undefined,
    verification,
    strict,
    resolvedDisclosures,
    records,
    recordIndex,
    countersignatures: verification.countersignatures,
    countersigners,
    extensions: verification.extensions,
    completeness: {
      graphClosure: verification.graphClosure,
      intervalCoverage: verification.intervalCoverage,
      perRecordMembership: verification.perRecordMembership,
      memberships:
        object(certificate) && object(certificate.memberships)
          ? certificate.memberships
          : {},
    },
  });
  contexts.add(context);
  return context;
}

function resolveFromVerification(
  bundle: unknown,
  results: readonly DisclosureResult[],
  index: ReadonlyMap<string, RecordWithId>,
): VerifiedBundleContext["resolvedDisclosures"] {
  const status = new Map<string, string>();
  for (const result of results)
    status.set(`${result.capsuleId}\u0000${result.member}`, result.status);
  const overlay =
    object(bundle) && object(bundle.disclosures) ? bundle.disclosures : {};
  const resolved = new Map<
    string,
    Readonly<Record<DisclosureField, DisclosureResolution>>
  >();
  const one = (id: string, field: DisclosureField): DisclosureResolution => {
    const mark = commitmentMark(index.get(id), field);
    // A record's entry that is not an object is reported for the record, with
    // no member: something was supplied and it is wrong, not withheld.
    if (status.get(`${id}\u0000`) === DISCLOSURE_MISMATCH) return MISMATCHED;
    if (unknownMark(mark)) {
      // Only an unchecked or an absent value reads so; a malformed entry or a
      // member with no committed digest stays the mismatch it is below.
      const found = status.get(`${id}\u0000${field}`);
      if (found === DISCLOSURE_UNCHECKED) return unchecked(mark);
      if (found === undefined || found === "withheld")
        return withheldUnknown(mark);
    }
    switch (status.get(`${id}\u0000${field}`)) {
      case DISCLOSURE_MATCH: {
        const entry = overlay[id];
        return object(entry) && Object.hasOwn(entry, field)
          ? Object.freeze({
              state: "disclosed",
              // A marked member is disclosed as its pair; a reader reads the
              // value inside, which the match has already checked.
              payload:
                commitmentMark(index.get(id), field) === undefined
                  ? entry[field]
                  : (entry[field] as Record<string, unknown>)["value"],
            })
          : MISMATCHED;
      }
      case DISCLOSURE_MISMATCH:
      case DISCLOSURE_NO_COMMITTED_DIGEST:
        return MISMATCHED;
      default:
        return WITHHELD;
    }
  };
  for (const id of index.keys())
    resolved.set(
      id,
      Object.freeze({
        agent_input: one(id, "agent_input"),
        agent_output: one(id, "agent_output"),
      }),
    );
  return new ReadonlyMapView(resolved);
}

/**
 * One record's disclosable member as the verifier resolved it. A record the
 * context does not hold (absent, or rejected by the verifier) is `withheld`.
 */
export function disclosureOf(
  context: VerifiedBundleContext,
  capsuleId: string,
  field: DisclosureField,
): DisclosureResolution {
  return context.resolvedDisclosures.get(capsuleId)?.[field] ?? WITHHELD;
}

/** The verified payload of a member, or undefined when withheld or mismatched. */
export function verifiedPayload(
  context: VerifiedBundleContext,
  capsuleId: string,
  field: DisclosureField,
): unknown {
  return disclosureOf(context, capsuleId, field).payload;
}

/**
 * Resolve one disclosable member of a record from a disclosure overlay,
 * standalone. Kept for callers outside a {@link VerifiedBundleContext};
 * no builder in this library calls it -- they read the context's
 * `resolvedDisclosures`, derived from `verifyBundle`. The overlay is keyed
 * by `capsule_id`; a supplied value is `disclosed` only when its JSON-DIGEST
 * equals the digest the record committed to (DE-3), otherwise
 * `disclosure_mismatch`; an absent value is `withheld`.
 */
export const resolveDisclosure = async (
  record: RecordWithId,
  disclosures: ObjectValue,
  field: DisclosureField,
): Promise<DisclosureResolution> => {
  const entry = disclosures[record.capsule_id];
  const mark = commitmentMark(record, field);
  if (!object(entry) || !Object.hasOwn(entry, field))
    return unknownMark(mark) ? withheldUnknown(mark) : { state: "withheld" };
  // Under a mark this reader does not know the value is not compared or shown.
  if (unknownMark(mark)) return unchecked(mark);
  const committed = resolveDisclosurePath(
    record as ParsedJson,
    disclosureEligibleFields[field],
  );
  if (isHex64(committed)) {
    try {
      const read = readDisclosed(mark, entry[field]);
      if (read.ok && (await jsonDigest(entry[field])) === committed)
        return { state: "disclosed", payload: read.value };
    } catch (error) {
      rethrowComputationFailure(error);
      /* a value JCS cannot render cannot be the committed preimage */
    }
  }
  return { state: "disclosure_mismatch" };
};

/** The standalone {@link resolveDisclosure} payload, or undefined. */
export const disclosurePayload = async (
  record: RecordWithId,
  disclosures: ObjectValue,
  field: DisclosureField,
): Promise<unknown> =>
  (await resolveDisclosure(record, disclosures, field)).payload;

// -- the producer ---------------------------------------------------------------
//
// `buildEvidenceBundle` assembles a Bundle from a `ProofSource` and checks the
// result with strict `verifyBundle` and the caller's candidate public keys
// before returning it. It holds no signing key and trusts nothing the source returns: the checkpoint is verified from its COSE
// form, and every proof and record is checked by the strict verifier.

/** The producer refused to build the Bundle; the message says why. */
export class BundleBuildError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "BundleBuildError";
  }
}

/**
 * A record as a store holds it: the Capsule's JSON bytes and its Producer
 * Envelope bytes (empty when the record is unsigned).
 */
export interface StoredRecord {
  readonly capsule: Uint8Array;
  readonly producerEnvelope: Uint8Array;
}

/** A membership's `inclusion_proof`, in the Bundle's wire shape. */
export interface BundleInclusionProof {
  readonly v: 1;
  readonly kind: "inclusion";
  readonly size: number;
  readonly leaf_index: number;
  readonly witness: readonly string[];
  readonly peaks_left: readonly string[];
  readonly peaks_right: readonly string[];
}

/** A completeness certificate's `range_proof`, in the Bundle's wire shape. */
export interface BundleRangeProof {
  readonly from_seq: number;
  readonly to_seq: number;
  readonly size: number;
  readonly from_index: number;
  readonly to_index: number;
  readonly witness: readonly string[];
}

/**
 * The read-only proof material {@link buildEvidenceBundle} reads.
 *
 * - `checkpoint()`: the signed CLL COSE checkpoint the Bundle is built against.
 * - `leaves()`: the 32-byte value of every leaf, seq 1 to
 *   `leafCount(mmr_size)`, in order; a record's value is its Capsule ID.
 * - `record(capsuleId)`: the stored record, or `undefined` when the log does
 *   not hold that leaf as a record. Any other failure rejects.
 * - `inclusionProof(seq)`: the inclusion proof for that leaf at the
 *   checkpoint's size.
 * - `rangeProof(firstSeq)`: the range proof over `[firstSeq, tip]`.
 *
 * Optional capability: `leafContent(seq)`, the content of a leaf that is not
 * a record (a padding record's four members), or `undefined` when the source
 * does not hold it. {@link buildEvidenceBundle} reads it only with
 * `carryNonRecordLeaves: true`; a source without it builds exactly as before.
 */
export interface ProofSource {
  checkpoint(): Promise<Uint8Array>;
  leaves(): Promise<readonly Uint8Array[]>;
  record(capsuleId: string): Promise<StoredRecord | undefined>;
  inclusionProof(seq: number): Promise<BundleInclusionProof>;
  rangeProof(firstSeq: number): Promise<BundleRangeProof>;
  leafContent?(seq: number): Promise<unknown>;
  /**
   * The MMR leaf format the log is written in, which the certificate names. A
   * source without it is taken to be a `"cll-02"` log.
   */
  leafFormat?(): Promise<LeafFormat>;
}

/** The CLL backend members {@link proofSourceFromCll} reads. */
export interface CllProofBackend {
  scanEntries(
    afterSeq: bigint,
    limit: number,
  ): Promise<readonly { readonly value: Uint8Array }[]>;
  loadCll(): Promise<{
    readonly nodes: readonly Uint8Array[];
    readonly checkpoint?: Uint8Array;
    readonly checkpointSize?: bigint;
    readonly checkpointIndexedSeq?: bigint;
  }>;
}

/**
 * A record store: `get` resolves to the Capsule's bytes and its Producer
 * Envelope bytes, and rejects with an error whose `code` is `"not_found"` for
 * a record it does not hold.
 */
export interface RecordStore {
  get(capsuleId: string): Promise<{
    readonly capsule: Uint8Array;
    readonly producerEnvelope?: Uint8Array;
  }>;
}

export interface BuildEvidenceBundleOptions {
  /** The Capsule ID the Bundle is built around. */
  readonly root: string;
  /**
   * Required: the first seq of a range proof that ends at the checkpoint tip,
   * carrying every record in `[intervalFrom, tip]` and none below it; or
   * `null` for no range proof, each record proven alone
   * (`completeness.selection: "producer-selected"`, read as INCOMPLETE).
   */
  readonly intervalFrom: number | null;
  /** The citation depth from `root`; 2 when not given. */
  readonly closureDepth?: number;
  /** Further records to carry. */
  readonly include?: readonly string[];
  /** The Bundle-level disclosure overlay, by Capsule ID and member. */
  readonly disclosures?: Readonly<
    Record<string, Readonly<Record<string, unknown>>>
  >;
  readonly suppressedFields?: readonly string[];
  /**
   * Derived from the overlay when not given; a given `all` must reveal every
   * committed, unsuppressed member of each record the overlay discloses.
   */
  readonly payloadsMode?: "all" | "selected";
  /** A raw 32-byte Ed25519 public key: adds `producer-key/v1`. */
  readonly producerKey?: Uint8Array;
  /**
   * Extension blocks of any kind but `producer-key/v1`, `composed/v1` and
   * `record-keys/v1` (built from `candidateKeys`).
   */
  readonly extensions?: Readonly<Record<string, unknown>>;
  /** The producer's self-report, carried as given. */
  readonly verification?: Readonly<Record<string, unknown>>;
  /**
   * Let a range cover a padding leaf: the source's `leafContent(seq)` is
   * carried in `completeness_certificate.non_record_leaves` (Bundle -02). Off
   * by default because a verifier that predates -02 reads such a Bundle as
   * missing those seqs; turn it on only for readers that check the member.
   */
  readonly carryNonRecordLeaves?: boolean;
  /**
   * The caller's COSE_Key public keys for stored records signed with
   * ML-DSA-65 (-49) or ML-DSA-87 (-50), used as in {@link verifyBundle}. A
   * stored ML-DSA envelope that does not verify under one of them (or that
   * this runtime cannot check) is refused. A signature that verifies shows a
   * key the caller supplied, not that the key belongs to any named signer.
   * Ed25519 records need no key. Each ML-DSA key a carried record's signature
   * names goes into the Bundle's `record-keys/v1` block, at most 16.
   */
  readonly candidateKeys?: readonly CoseKey[];
  /**
   * Given the `kid` of each named key that did not fit in `record-keys/v1`,
   * after the Bundle has checked itself. Without it, they go to
   * `console.warn`.
   */
  readonly leftOutRecordKeys?: (kids: readonly string[]) => void;
  /**
   * The keys trusted to sign the source's checkpoint, as in
   * {@link verifyBundle}. An ML-DSA checkpoint needs its key.
   */
  readonly checkpointKeys?: readonly TrustedKey[];
}

export interface BuildUnprovenBundleOptions {
  readonly root: string;
  readonly closureDepth?: number;
  readonly disclosures?: Readonly<
    Record<string, Readonly<Record<string, unknown>>>
  >;
  readonly suppressedFields?: readonly string[];
  /**
   * The caller's COSE_Key public keys for records signed with ML-DSA (-49,
   * -50), used only to check the result: the records are carried as given, and
   * an ML-DSA record's `key_id` is a thumbprint of the key that verifies it. A
   * record whose signature does not verify under them is refused. One whose
   * `kid` none of them matches, while its `key_id` could name that key, or one
   * this runtime cannot check, is carried as `unchecked`, and
   * {@link verifyBundle} never counts it as a pass. Each key a record's
   * signature names goes into `record-keys/v1`, at most 16.
   */
  readonly candidateKeys?: readonly CoseKey[];
  /** As in {@link BuildEvidenceBundleOptions.leftOutRecordKeys}. */
  readonly leftOutRecordKeys?: (kids: readonly string[]) => void;
}

// Extension kinds this package owns; `extensions` cannot set them.
const OWNED_EXTENSIONS = [
  "producer-key/v1",
  COMPOSED_KIND,
  RECORD_KEYS_V1,
] as const;
const PAYLOADS_MODES = ["all", "selected"] as const;

const toHex = (bytes: Uint8Array): string =>
  Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
const eligible = (member: string): boolean =>
  Object.hasOwn(disclosureEligibleFields, member);
const sortedText = (values: Iterable<string>): string =>
  JSON.stringify([...values].sort(byCodePoint));

/**
 * A {@link ProofSource} over a CLL backend (`scanEntries` and `loadCll`) and
 * a record store. The proofs are built from the backend's MMR nodes at the
 * latest checkpoint's size. The backend state is read once, on first use, and
 * the source serves that one consistent snapshot; a checkpoint cut later is
 * seen only by a new source.
 */
export function proofSourceFromCll(
  backend: CllProofBackend,
  records: RecordStore,
): ProofSource {
  let loaded:
    | Promise<{
        cll: Cll;
        state: Awaited<ReturnType<CllProofBackend["loadCll"]>>;
        tree: MmrTree;
      }>
    | undefined;
  const load = () =>
    (loaded ??= (async () => {
      // cll first: a missing peer is named before any backend is read.
      const cll = await requireCll("building a Bundle proof source");
      const state = await backend.loadCll();
      return { cll, state, tree: new cll.MmrTree(state.nodes) };
    })());
  const signed = async () => {
    const { cll, state, tree } = await load();
    if (state.checkpoint === undefined || state.checkpointSize === undefined)
      throw new BundleBuildError(
        "the log has no checkpoint: nothing can be proven until one is cut",
      );
    return { cll, cose: state.checkpoint, size: state.checkpointSize, tree };
  };
  return {
    async checkpoint() {
      return Uint8Array.from((await signed()).cose);
    },
    async leaves() {
      const { state } = await load();
      if (state.checkpoint === undefined) return [];
      const want = state.checkpointIndexedSeq ?? 0n,
        out: Uint8Array[] = [];
      while (BigInt(out.length) < want) {
        const remaining = want - BigInt(out.length);
        const page = await backend.scanEntries(
          BigInt(out.length),
          remaining < 1000n ? Number(remaining) : 1000,
        );
        if (!page.length) break;
        for (const entry of page) out.push(Uint8Array.from(entry.value));
      }
      return out;
    },
    async leafFormat() {
      const { cll, state } = await load();
      const [first] = await backend.scanEntries(0n, 1);
      const node = state.nodes[0];
      return first === undefined || node === undefined
        ? "cll-02"
        : cll.detectLeafFormat(node, first.value);
    },
    async record(capsuleId) {
      try {
        const stored = await records.get(capsuleId);
        return {
          capsule: stored.capsule,
          producerEnvelope: stored.producerEnvelope ?? new Uint8Array(),
        };
      } catch (error) {
        // The record-store contract's not-found code.
        if (
          error !== null &&
          typeof error === "object" &&
          (error as { code?: unknown }).code === "not_found"
        )
          return undefined;
        throw error;
      }
    },
    async inclusionProof(seq) {
      const { cll, size, tree } = await signed();
      const proof = await cll.inclusionProof(tree, BigInt(seq - 1), size);
      return {
        v: 1,
        kind: "inclusion",
        size: proof.size,
        leaf_index: proof.leaf_index,
        witness: [...proof.witness],
        peaks_left: [...proof.peaks_left],
        peaks_right: [...proof.peaks_right],
      };
    },
    async rangeProof(firstSeq) {
      const { cll, size, tree } = await signed();
      const tip = cll.leafCount(size) ?? 0n;
      const proof = await cll.rangeProof(
        tree,
        BigInt(firstSeq - 1),
        tip - 1n,
        size,
      );
      return {
        from_seq: firstSeq,
        to_seq: Number(tip),
        size: proof.size,
        from_index: proof.from_index,
        to_index: proof.to_index,
        witness: [...proof.witness],
      };
    },
  };
}

function committedMembers(record: Bundle): string[] {
  return Object.entries(disclosureEligibleFields)
    .filter(
      ([, path]) =>
        typeof resolveDisclosurePath(record as ParsedJson, path) === "string",
    )
    .map(([member]) => member)
    .sort(byCodePoint);
}

function copyDisclosures(raw: unknown): Record<string, unknown> {
  if (raw === undefined || raw === null) return {};
  if (!object(raw)) throw new BundleBuildError("disclosures is not an object");
  return Object.fromEntries(
    Object.entries(raw).map(([id, members]) => [
      id,
      object(members) ? { ...members } : members,
    ]),
  );
}

function checkOptions(
  closureDepth: unknown,
  disclosures: Record<string, unknown>,
  suppressedFields: readonly string[],
  payloadsMode: unknown,
  extensions: Record<string, unknown>,
): void {
  if (!integer(closureDepth) || closureDepth < 0)
    throw new BundleBuildError(
      "closureDepth must be a non-negative safe integer",
    );
  if (
    payloadsMode !== undefined &&
    !PAYLOADS_MODES.includes(payloadsMode as "all")
  )
    throw new BundleBuildError(
      `payloadsMode must be one of ${JSON.stringify(PAYLOADS_MODES)}`,
    );
  const ineligible = suppressedFields.filter((member) => !eligible(member));
  if (ineligible.length)
    throw new BundleBuildError(
      `suppressedFields names members that are not disclosure-eligible: ${sortedText(ineligible)}`,
    );
  for (const [id, members] of Object.entries(disclosures)) {
    if (!object(members))
      throw new BundleBuildError(`disclosures[${id}] is not an object`);
    const bad = Object.keys(members).filter((member) => !eligible(member));
    if (bad.length)
      throw new BundleBuildError(
        `disclosures[${id}] names members that are not disclosure-eligible: ${sortedText(bad)}`,
      );
    const both = Object.keys(members).filter((member) =>
      suppressedFields.includes(member),
    );
    if (both.length)
      throw new BundleBuildError(
        `disclosures[${id}] reveals member(s) declared suppressed: ${sortedText(both)}`,
      );
  }
  const owned = OWNED_EXTENSIONS.filter((kind) =>
    Object.hasOwn(extensions, kind),
  );
  if (owned.length)
    throw new BundleBuildError(
      `extensions cannot set kinds this producer owns: ${sortedText(owned)}`,
    );
}

/**
 * Records reached from `root` within `depth` citation edges (root included),
 * and the targets `lookup` does not hold, in first-seen order: the traversal
 * {@link verifyBundle} checks graph closure with.
 */
async function closure(
  root: string,
  depth: number,
  lookup: (capsuleId: string) => Promise<Bundle | undefined>,
): Promise<{ found: Map<string, Bundle>; missing: string[] }> {
  const rootRecord = await lookup(root);
  if (rootRecord === undefined)
    throw new BundleBuildError(`root ${root}: no such record`);
  const found = new Map([[root, rootRecord]]),
    missing: string[] = [];
  let frontier = [root];
  for (let level = 0; level < depth && frontier.length; level += 1) {
    const next: string[] = [];
    for (const source of frontier)
      for (const target of citations(found.get(source)!)) {
        if (found.has(target) || missing.includes(target)) continue;
        const record = await lookup(target);
        if (record === undefined) missing.push(target);
        else {
          found.set(target, record);
          next.push(target);
        }
      }
    frontier = next;
  }
  return { found, missing };
}

function completenessBlock(
  records: readonly Bundle[],
  closureDepth: number,
  missing: readonly string[],
  disclosures: Record<string, unknown>,
  suppressedFields: readonly string[],
  payloadsMode: string | undefined,
): Record<string, unknown> {
  const suppressed = [...new Set(suppressedFields)].sort(byCodePoint);
  const unrevealed: [string, string][] = [];
  for (const record of records) {
    const id = capsuleIdOf(record),
      revealed = disclosures[id];
    for (const member of committedMembers(record))
      if (
        !suppressed.includes(member) &&
        !(object(revealed) && Object.hasOwn(revealed, member))
      )
        unrevealed.push([id, member]);
  }
  const overlay = Object.keys(disclosures).length > 0;
  if (payloadsMode === "all" && overlay) {
    const gaps = unrevealed.filter(([id]) => Object.hasOwn(disclosures, id));
    if (gaps.length)
      throw new BundleBuildError(
        `payloadsMode all, but the disclosures overlay does not reveal: ${gaps
          .map(([id, member]) => `${id}:${member}`)
          .join(", ")}`,
      );
  }
  return {
    closure_depth: closureDepth,
    records_mode: missing.length ? "declared_incomplete" : "complete",
    payloads_mode: payloadsMode ?? (unrevealed.length ? "selected" : "all"),
    suppressed_fields: suppressed,
    missing: [...missing],
  };
}

const noCanonicalDigest = (detail?: string): BundleBuildError =>
  new BundleBuildError(
    `the bundle has no canonical digest: extensions and verification must hold only JSON that canonicalizes (no fractional numbers or integers beyond 2**53 - 1)${detail === undefined ? "" : `; ${detail}`}`,
  );

/**
 * Refuse caller input that has no canonical form before anything reads it,
 * and return a structural copy of each value so the Bundle never aliases a
 * caller object. JCS, the bundle digest's own canonicalization, rejects
 * fractional and unsafe numbers and nesting beyond its depth limit without
 * recursing past it; the copy is its canonical bytes decoded again.
 */
function canonicalInput<T extends Record<string, unknown>>(input: T): T {
  const out: Record<string, unknown> = {};
  for (const [name, value] of Object.entries(input))
    if (value !== undefined) {
      let bytes: Uint8Array;
      try {
        bytes = jcs(value);
      } catch (error) {
        throw noCanonicalDigest(
          `${name}: ${error instanceof Error ? error.message : String(error)}`,
        );
      }
      out[name] = plainIntegers(decodeStrictJson(bytes));
    }
  return out as T;
}

/**
 * A copy of a source's hash list made by index, not through its iterator, so
 * holes and non-hash members are seen; undefined unless every member is a
 * hash. Called inside the caller's error boundary.
 */
function hashList(list: readonly string[]): string[] | undefined {
  const out: unknown[] = [];
  for (let index = 0; index < list.length; index += 1) out.push(list[index]);
  return out.every(isHex64) ? out : undefined;
}

/**
 * A source's inclusion proof, parsed as the verifier parses it, with only its
 * wire fields copied; parsing and copying share one error boundary.
 */
function inclusionProofWire(seq: number, raw: unknown): BundleInclusionProof {
  let wire: BundleInclusionProof | undefined;
  try {
    const proof = parseProof(raw);
    const witness = proof && hashList(proof.witness),
      left = proof && hashList(proof.peaks_left),
      right = proof && hashList(proof.peaks_right);
    if (proof && witness && left && right)
      wire = {
        v: 1,
        kind: "inclusion",
        size: proof.size,
        leaf_index: proof.leaf_index,
        witness,
        peaks_left: left,
        peaks_right: right,
      };
  } catch {
    wire = undefined; // a getter that throws, say
  }
  if (wire === undefined)
    throw new BundleBuildError(
      `the source's inclusion proof for seq ${seq} is malformed`,
    );
  return wire;
}

/**
 * A source's range proof, parsed as the verifier parses it, with only its
 * wire fields copied; parsing and copying share one error boundary.
 */
function rangeProofWire(raw: unknown): BundleRangeProof {
  let wire: BundleRangeProof | undefined;
  try {
    const range = parseRangeProof(raw);
    const witness = range && hashList(range.witness);
    if (range && witness)
      wire = {
        from_seq: range.fromSeq,
        to_seq: range.toSeq,
        size: range.size,
        from_index: range.fromIndex,
        to_index: range.toIndex,
        witness,
      };
  } catch {
    wire = undefined;
  }
  if (wire === undefined)
    throw new BundleBuildError("the source's range proof is malformed");
  return wire;
}

/**
 * The stored record as a Bundle carries it: the Capsule, with a claimed
 * Producer Envelope re-inlined as its local-only `signature` and `key_id`
 * (both outside the `capsule_id` preimage). `key_id` is the raw key for
 * Ed25519 and the envelope's `kid` for ML-DSA.
 */
async function decodeRecord(
  capsuleId: string,
  stored: StoredRecord,
  candidateKeys: readonly CoseKey[],
): Promise<Bundle> {
  let capsule: unknown;
  try {
    if (!(stored.capsule instanceof Uint8Array))
      throw new TypeError("capsule is not bytes");
    capsule = plainIntegers(decodeStrictJson(stored.capsule));
  } catch (error) {
    throw new BundleBuildError(
      `record ${capsuleId}: the stored capsule is not a JSON object (${String(error)})`,
    );
  }
  if (!object(capsule))
    throw new BundleBuildError(
      `record ${capsuleId}: the stored capsule is not a JSON object`,
    );
  if (capsule.capsule_id !== capsuleId)
    throw new BundleBuildError(
      `record ${capsuleId}: the store returned a different capsule`,
    );
  // Only a verified envelope may claim authorship: inline copies are dropped.
  delete capsule.signature;
  delete capsule.key_id;
  const envelope = stored.producerEnvelope ?? new Uint8Array();
  if (envelope.length) {
    const checked = await verifyProducerEnvelope(
      capsuleId,
      envelope,
      candidateKeys,
    );
    if (!checked.ok || checked.publicKey === undefined)
      throw new BundleBuildError(
        `record ${capsuleId}: its producer envelope does not verify`,
      );
    setMember<unknown>(capsule, "signature", toHex(envelope));
    setMember<unknown>(
      capsule,
      "key_id",
      // -8 names its key by the raw key; -49 and -50 by the thumbprint in kid.
      toHex(checked.alg === -8 ? checked.publicKey : checked.kid!),
    );
  }
  return capsule;
}

/**
 * Build an Evidence Bundle around `options.root` from `source`
 * ({@link BuildEvidenceBundleOptions}).
 *
 * Needs `@action-state-group/cll` for its COSE checkpoint verifier. Rejects
 * with {@link BundleBuildError} on every refusal, including any result strict
 * {@link verifyBundle} calls INVALID; a declared-incomplete closure or an
 * unsigned record is stated, not refused.
 */
export async function buildEvidenceBundle(
  source: ProofSource,
  options: BuildEvidenceBundleOptions,
): Promise<Record<string, unknown>> {
  // Copied before the first await: later changes by the caller have no effect.
  const { leftOutRecordKeys } = options;
  const candidateKeys = snapshotKeys(options.candidateKeys);
  const checkpointKeys = snapshotCheckpointKeys(options.checkpointKeys);
  await requireCheckpointKeySupport(checkpointKeys);
  const checkpointMetadata = await loadCheckpointMetadata();
  if (!checkpointMetadata)
    throw new BundleBuildError(
      "building a Bundle needs @action-state-group/cll's checkpoint verifier: install @action-state-group/cll",
    );
  const { root, intervalFrom, producerKey } = options;
  // By index, so a hole (which `every` would skip) is refused too.
  const include: string[] = [];
  if (options.include !== undefined && !Array.isArray(options.include))
    throw new BundleBuildError("include must be a list of Capsule IDs");
  for (let index = 0; index < (options.include?.length ?? 0); index += 1) {
    const id: unknown = options.include![index];
    if (typeof id !== "string")
      throw new BundleBuildError("include must be a list of Capsule IDs");
    include.push(id);
  }
  if (
    producerKey !== undefined &&
    (!(producerKey instanceof Uint8Array) || producerKey.length !== 32)
  )
    throw new BundleBuildError(
      "producerKey must be a raw 32-byte Ed25519 public key",
    );
  for (const name of ["extensions", "verification"] as const)
    if (options[name] !== undefined && !object(options[name]))
      throw new BundleBuildError(`${name} must be a JSON object`);
  const copied = canonicalInput({
    disclosures: options.disclosures,
    extensions: options.extensions,
    verification: options.verification,
  });
  const closureDepth = options.closureDepth ?? 2,
    suppressedFields = options.suppressedFields ?? [],
    disclosures = copyDisclosures(copied.disclosures),
    extensions: Record<string, unknown> = { ...copied.extensions };
  checkOptions(
    closureDepth,
    disclosures,
    suppressedFields,
    options.payloadsMode,
    extensions,
  );
  if (
    intervalFrom === undefined ||
    (intervalFrom !== null && (!integer(intervalFrom) || intervalFrom < 1))
  )
    throw new BundleBuildError(
      "intervalFrom is required: a seq of at least 1, or null for no range proof",
    );

  const cose = await source.checkpoint();
  let signed: Awaited<ReturnType<CheckpointMetadata>>;
  try {
    signed =
      cose instanceof Uint8Array
        ? await peerCall("checkpoint hash", () =>
            checkpointMetadata(cose, checkpointKeys),
          )
        : undefined;
  } catch (error) {
    rethrowComputationFailure(error);
    signed = undefined;
  }
  const tipCount =
    signed === undefined
      ? undefined
      : (await requireCll("building a Bundle")).leafCount(signed.size);
  if (signed === undefined || tipCount === undefined)
    throw new BundleBuildError("the checkpoint does not verify");
  const tip = Number(tipCount);
  const leaves = [...(await source.leaves())];
  if (
    leaves.length !== tip ||
    leaves.some(
      (value) => !(value instanceof Uint8Array) || value.length !== 32,
    )
  )
    throw new BundleBuildError(
      `the source gave ${leaves.length} leaves; the checkpoint covers ${tip} 32-byte leaves`,
    );
  const seqOf = new Map<string, number>();
  leaves.forEach((value, index) => {
    const id = toHex(value);
    if (!seqOf.has(id)) seqOf.set(id, index + 1);
  });

  const lookup = async (capsuleId: string): Promise<Bundle | undefined> => {
    const stored = await source.record(capsuleId);
    if (stored === undefined || stored === null) return undefined;
    if (!seqOf.has(capsuleId))
      throw new BundleBuildError(
        `record ${capsuleId} is not a leaf at or below the checkpoint (not yet covered, or not in this log)`,
      );
    return decodeRecord(capsuleId, stored, candidateKeys);
  };

  const { found: carried, missing } = await closure(root, closureDepth, lookup);
  for (const capsuleId of include)
    if (!carried.has(capsuleId)) {
      const record = await lookup(capsuleId);
      if (record === undefined)
        throw new BundleBuildError(`include: no such record: ${capsuleId}`);
      carried.set(capsuleId, record);
    }

  const certificate: Record<string, unknown> = {
    log_id: signed.logId,
    range_root: signed.root,
  };
  if (intervalFrom !== null) {
    if (intervalFrom > tip)
      throw new BundleBuildError(
        `intervalFrom ${intervalFrom} is past the checkpoint tip ${tip}`,
      );
    const below = [...carried.keys()]
      .map((id) => [seqOf.get(id)!, id] as const)
      .filter(([seq]) => seq < intervalFrom)
      .sort(([a, x], [b, y]) => a - b || byCodePoint(x, y));
    if (below.length)
      throw new BundleBuildError(
        `record(s) below intervalFrom ${intervalFrom}: ${below
          .map(([seq, id]) => `${id} (seq ${seq})`)
          .join(", ")}; lower it or build without a range`,
      );
    const nonRecord: Record<string, unknown>[] = [];
    for (let seq = intervalFrom; seq <= tip; seq += 1) {
      const capsuleId = toHex(leaves[seq - 1]!);
      if (carried.has(capsuleId)) continue;
      const record = await lookup(capsuleId);
      if (record === undefined) {
        const content =
          options.carryNonRecordLeaves === true
            ? await paddingContent(source, seq, capsuleId)
            : undefined;
        if (content === undefined)
          throw new BundleBuildError(
            `seq ${seq} in the interval is not a record the source holds; a range cannot cover it: start the interval after it or build without a range`,
          );
        nonRecord.push({ seq, content });
        continue;
      }
      carried.set(capsuleId, record);
    }
    certificate.first_seq = intervalFrom;
    certificate.last_seq = tip;
    certificate.body_digests = leaves
      .slice(intervalFrom - 1, tip)
      .map((value) => toHex(value));
    certificate.range_proof = rangeProofWire(
      await source.rangeProof(intervalFrom),
    );
    if (nonRecord.length) certificate.non_record_leaves = nonRecord;
  }

  const ordered = [...carried.keys()].sort(
    (a, b) => seqOf.get(a)! - seqOf.get(b)!,
  );
  const unknown = Object.keys(disclosures).filter((id) => !carried.has(id));
  if (unknown.length)
    throw new BundleBuildError(
      `disclosures given for record(s) the bundle does not carry: ${sortedText(unknown)}`,
    );
  const records = ordered.map((id) => carried.get(id)!);
  const memberships: Record<string, unknown> = {};
  for (const id of ordered) {
    const seq = seqOf.get(id)!;
    setMember(memberships, id, {
      log_coordinates: { log_id: signed.logId, seq, leaf_index: seq - 1 },
      inclusion_proof: inclusionProofWire(
        seq,
        await source.inclusionProof(seq),
      ),
    });
  }
  certificate.memberships = memberships;
  const leafFormat = (await source.leafFormat?.()) ?? "cll-02";
  if (leafFormat !== "cll-02") certificate.leaf = leafFormat;
  const completeness = completenessBlock(
    records,
    closureDepth,
    missing,
    disclosures,
    suppressedFields,
    options.payloadsMode,
  );
  if (intervalFrom === null)
    completeness.selection = SELECTION_PRODUCER_SELECTED;
  const bundle: Bundle = {
    bundle_version: "2",
    bundle_kind: "evidence-bundle/v2",
    root,
    records,
    completeness,
    completeness_certificate: certificate,
    checkpoint: {
      log_id: signed.logId,
      mmr_size: Number(signed.size),
      root: signed.root,
      prev_size: Number(signed.previousSize),
      prev_root: signed.previousRoot,
      key_id: signed.keyId,
      timestamp: signed.timestamp,
      cose: encodeBase64Url(cose),
    },
  };
  if (Object.keys(disclosures).length) bundle.disclosures = disclosures;
  if (producerKey !== undefined)
    extensions["producer-key/v1"] = { public_key: toHex(producerKey) };
  if (Object.keys(extensions).length) bundle.extensions = extensions;
  if (copied.verification !== undefined)
    bundle.verification = copied.verification;
  return checkedWithRecordKeys(
    bundle,
    leftOutRecordKeys,
    candidateKeys,
    checkpointKeys,
  );
}

/**
 * The source's content for a non-record leaf, when it is a padding record
 * whose recomputed `capsule_id` is that leaf; undefined when the source has
 * no `leafContent` or holds nothing for `seq`. Any other content is refused
 * by name: the producer carries padding only.
 */
async function paddingContent(
  source: ProofSource,
  seq: number,
  leafHex: string,
): Promise<Bundle | undefined> {
  if (typeof source.leafContent !== "function") return undefined;
  const stored = await source.leafContent(seq);
  if (stored === undefined || stored === null) return undefined;
  if (!object(stored) || stored.record_type !== PADDING)
    throw new BundleBuildError(
      `seq ${seq}: the source's leaf content is not a padding record; a range cannot cover it`,
    );
  // Local-only producer envelope members are outside the leaf's preimage.
  const content = Object.fromEntries(
    Object.entries(stored).filter(
      ([name]) => name !== "signature" && name !== "key_id",
    ),
  );
  let copied: Bundle;
  try {
    copied = plainIntegers(decodeStrictJson(jcs(content))) as Bundle;
  } catch {
    throw new BundleBuildError(
      `seq ${seq}: the padding record has no canonical digest`,
    );
  }
  const leaf = await paddingLeaf(copied);
  if (leaf !== leafHex || copied.capsule_id !== leafHex)
    throw new BundleBuildError(
      `seq ${seq}: the padding record does not hash to the leaf`,
    );
  return copied;
}

/**
 * Adds record-keys/v1, self-checks, and only then tells the caller which keys
 * were left out: nothing the caller does there can change what was checked.
 */
async function checkedWithRecordKeys(
  bundle: Bundle,
  report: ((kids: readonly string[]) => void) | undefined,
  candidateKeys: readonly CoseKey[],
  checkpointKeys?: readonly TrustedKey[],
): Promise<Bundle> {
  const added = await addRecordKeys(bundle, candidateKeys);
  const checked = await selfChecked(
    added.bundle,
    candidateKeys,
    checkpointKeys,
  );
  if (added.leftOut.length) {
    // The caller is always told: to the console when it takes no callback.
    if (report) report(added.leftOut);
    else
      console.warn(
        `record-keys/v1 holds 16 keys; left out: ${added.leftOut.join(", ")}`,
      );
  }
  return checked;
}

async function selfChecked(
  bundle: Bundle,
  candidateKeys: readonly CoseKey[],
  checkpointKeys?: readonly TrustedKey[],
): Promise<Bundle> {
  const result = await verifyBundle(bundle, {
    strict: true,
    candidateKeys,
    ...(checkpointKeys === undefined ? {} : { checkpointKeys }),
  });
  if (result.bundleDigest === undefined) throw noCanonicalDigest();
  if (result.strict.verdict === "INVALID") {
    const failed = result.strict.claims
      .filter((claim) => claim.status === "fail")
      .map(
        (claim) =>
          `${claim.name}: ${claim.findings.join(", ") || claim.status}`,
      );
    throw new BundleBuildError(
      `the bundle does not verify: ${failed.join("; ") || "not an evidence bundle"}`,
    );
  }
  return bundle;
}

/**
 * An Evidence Bundle with no log proof: no checkpoint and no certificate, for
 * Capsules that belong to no log. Every given record is carried; the closure
 * from `root` decides `missing`. Strict {@link verifyBundle} reads it as
 * INCOMPLETE. Rejects with {@link BundleBuildError}.
 */
export async function buildUnprovenBundle(
  given: readonly Readonly<Record<string, unknown>>[],
  options: BuildUnprovenBundleOptions,
): Promise<Record<string, unknown>> {
  const { root, leftOutRecordKeys } = options;
  const candidateKeys = snapshotKeys(options.candidateKeys);
  const copied = canonicalInput({
    records: given,
    disclosures: options.disclosures,
  });
  if (!Array.isArray(copied.records))
    throw new BundleBuildError("records must be a list of Capsules");
  const records = copied.records as readonly Readonly<
    Record<string, unknown>
  >[];
  const closureDepth = options.closureDepth ?? 2,
    suppressedFields = options.suppressedFields ?? [],
    disclosures = copyDisclosures(copied.disclosures);
  checkOptions(closureDepth, disclosures, suppressedFields, undefined, {});
  const ids = records.map((record) =>
    object(record) ? record.capsule_id : undefined,
  );
  if (!ids.every((id): id is string => typeof id === "string"))
    throw new BundleBuildError("every record needs a capsule_id");
  if (new Set(ids).size !== ids.length)
    throw new BundleBuildError("duplicate capsule_id among the records");
  const byId = new Map(ids.map((id, index) => [id, { ...records[index] }]));
  if (!byId.has(root))
    throw new BundleBuildError(`root ${root} is not among the records`);
  const unknown = Object.keys(disclosures).filter((id) => !byId.has(id));
  if (unknown.length)
    throw new BundleBuildError(
      `disclosures given for record(s) the bundle does not carry: ${sortedText(unknown)}`,
    );
  const { missing } = await closure(root, closureDepth, async (id) =>
    byId.get(id),
  );
  const carried = ids.map((id) => byId.get(id)!);
  const bundle: Bundle = {
    bundle_version: "2",
    bundle_kind: "evidence-bundle/v2",
    root,
    records: carried,
    completeness: completenessBlock(
      carried,
      closureDepth,
      missing,
      disclosures,
      suppressedFields,
      undefined,
    ),
  };
  if (Object.keys(disclosures).length) bundle.disclosures = disclosures;
  return checkedWithRecordKeys(bundle, leftOutRecordKeys, candidateKeys);
}
