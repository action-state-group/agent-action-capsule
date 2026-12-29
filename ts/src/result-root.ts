import { bundleDigest } from "./bundle.js";
import {
  commitmentMark,
  readDisclosed,
  unknownMark,
  notCheckedText,
  withheldUnknownText,
} from "./disclosure-commitment.js";
import {
  isHex64,
  jsonDigest,
  probeEd25519,
  rethrowComputationFailure,
  utf8JsonText,
  sha256Hex,
} from "./json.js";
import {
  AGENT_INPUT_ORIGINALS_EXTENSION,
  BOOK_PAYLOADS_EXTENSION,
} from "./extension-interpreters.js";
import { verifyProducerEnvelope } from "./producer-envelope-verification.js";
import { hexToBytes } from "./producer-envelope-wire.js";
import { computeCapsuleId, decodeCapsuleJson } from "./verify.js";
import {
  disclosureOf,
  verifiedBundleContext,
  verifiedPayload,
  type VerifiedBundleContext,
} from "./bundle.js";
import {
  asString,
  committedDigest,
  EvidenceGraphError,
  isObject,
  logCoordinates,
  recordTimes,
  type DisclosureField,
  type DisclosureResolution,
  type ObjectValue,
  type RecordTimes,
  type RecordWithId,
  type ResolvedLogCoordinates,
} from "./evidence-graph.js";
import {
  GATE_RESULT_RECORD_TYPE,
  GATE_RESULT_VERSION,
  resultRootGate,
  rootCarriesResult,
} from "./result-root-gate.js";

/**
 * Evidence Result v0 as the bundle root (spec/evidence-result-v0.md; schema
 * schemas/evidence-result-v0.json). The root record is a sealed capsule whose
 * disclosed member carries the Result document, in one of two forms: the
 * member IS the document (payload form), or the member is an evidence-book
 * record header of `record_type: "evidence_result"` whose `statement` is the
 * document (book form; see `resultRootGate` in result-root-gate.ts). Headlines -- coverage, buckets,
 * each claim's sufficiency / verdict / tier / grade -- are read from that
 * document and nowhere else; every drill-down is read from the records the
 * claims cite by digest, resolved against this same bundle.
 *
 * The one rule this module adds to the Result's own: a claim whose cited
 * evidence does not all resolve in `records` is `unsupported`. It is never
 * shown as `met`, and it is never dropped.
 *
 * Headline values are never taken on the producer's word (maintainer's
 * adversarial review, 2026-09-28). Four consequences, each pinned in
 * test/result-root.test.ts: the buckets must partition the claims exactly
 * (every claim in exactly one bucket, entries equal to claims) or the
 * Result is rejected; the coverage counts and the per-bucket counts are
 * recomputed from the claims, and a disagreement is carried as a
 * `countMismatches` entry and drawn as a marker beside the recomputed
 * value, never the stated one; a bundle carries exactly one Result v0 -- a
 * second candidate document anywhere in it is an error; and a `close`
 * claim's state is recomputed from the cited Close's inbound links in this
 * bundle when the Close is supplied, with the asserted value drawn only
 * under a `producer-asserted` marker when it is not.
 *
 * No JSON Schema validator is wired into this package, so `validateEvidenceResult`
 * mirrors the schema's required members, closed vocabularies and the
 * sufficiency/verdict if-then by hand; test/result-root.test.ts reads the
 * schema file and keeps the two in step. The mirror closes the document's
 * top level only, less its `x-` extension members (spec section 8a), which
 * it ignores. Every nested object is read open-world: members the schema
 * does not define are tolerated on a claim, a carrier, `aggregate`, its
 * coverage and buckets, and on digest and proof refs (a claim `type` this
 * module does not know renders as `unrecognized`, never dropped).
 */

export const RESULT_VERSION = GATE_RESULT_VERSION;

/**
 * The evidence-book `record_type` under which `capsulectl result build`
 * seals a Result into a book. A book bundle discloses a record's header
 * under `agent_input` (evidencebook's `HeaderMember`), so at such a root
 * `disclosures[root].agent_input` is the header and the Result document is
 * its `statement` member, verbatim.
 */
export const RESULT_RECORD_TYPE = GATE_RESULT_RECORD_TYPE;

/**
 * How the root member carries the Result: `payload` when the disclosed
 * member is the document itself (a capsule sealed by `AssembleBundle`);
 * `book` when it is an evidence-book record header whose `statement` is the
 * document (a bundle built by `evidencebook.Book.Bundle`).
 */
export type ResultRootForm = "payload" | "book";

export const TIERS = Object.freeze(["recomputed", "judged"] as const);
export const GRADES = Object.freeze([
  "self-attested",
  "witnessed",
  "countersigned",
] as const);
export const SUFFICIENCIES = Object.freeze([
  "SATISFIED",
  "GAP",
  "INSUFFICIENT",
  "UNKNOWN",
] as const);
export const VERDICTS = Object.freeze([
  "met",
  "not_met",
  "not_evaluable",
  "out_of_scope",
] as const);
/**
 * The buckets every aggregate carries. The fourth, `out_of_scope`, is
 * present exactly when a claim carries `out_of_scope_allowed` (spec section
 * 4.2).
 */
export const REQUIRED_BUCKETS = Object.freeze([
  "met",
  "not_met",
  "not_evaluable",
] as const);
export const EVIDENCE_STATUSES = Object.freeze([
  "SATISFIED",
  "INSUFFICIENT",
  "NOT_FOUND",
  "NOT_COMMITTED",
  "WITHHELD",
  "CONTRADICTED",
  "NOT_APPLICABLE",
  "UNKNOWN",
] as const);
export const DISCLOSED_STATUSES = Object.freeze([
  "SATISFIED",
  "INSUFFICIENT",
  "NOT_FOUND",
  "CONTRADICTED",
  "NOT_APPLICABLE",
  "UNKNOWN",
] as const);
export const PROOF_KINDS = Object.freeze([
  "inclusion_proof",
  "receipt",
] as const);
/**
 * The prefix of an extension member (spec section 8a): admitted on the
 * document and on a claim, and ignored by every reader.
 */
export const EXTENSION_PREFIX = "x-";
/**
 * The document's members: the schema closes the top level to these and to
 * `x-` extension members.
 */
export const RESULT_MEMBERS = Object.freeze([
  "result_version",
  "generated_at",
  "applicability_as_of",
  "claims",
  "aggregate",
  "view",
  "coverage_report",
  "plan_ref",
  "dataset_ref",
] as const);
export const CLAIM_REQUIRED = Object.freeze([
  "id",
  "contract_ref",
  "requirement_ref",
  "tier",
  "grade",
  "sufficiency",
  "verdict",
  "evidence",
  "proofs",
  "presentation",
] as const);

export type Tier = (typeof TIERS)[number];
export type Grade = (typeof GRADES)[number];
export type Sufficiency = (typeof SUFFICIENCIES)[number];
export type Verdict = (typeof VERDICTS)[number];
export type EvidenceStatus = (typeof EVIDENCE_STATUSES)[number];
export type ProofKind = (typeof PROOF_KINDS)[number];

/** The claim type this module renders as a requirement row. */
export const REQUIREMENT_CLAIM = "requirement";
/**
 * The claim type whose `close` body this module reads: one sealed Close,
 * cited by digest (`close_ref`), with a `close_state` the Result asserts
 * and this module recomputes (spec/evidence-result-v0.md section 4.1)
 * from the Close's COUNTERPARTY links only -- a link from the named
 * peer's book (`book_id` == the claim's `peer`, != the Close's) signed
 * under a different, VERIFIED `key_id` than the Close (see
 * `counterpartyLinks` and `signerOf`).
 */
export const CLOSE_CLAIM = "close";
/**
 * The claim type whose `reconcile` body this module reads
 * (spec/evidence-result-v0.md section 4.1, normative): the six-state tally
 * of one join between this book and one peer over one period. The tallies
 * are carried as written, and a claim whose stated sufficiency is not the
 * one they give is failed (see `reconcileSufficiency`).
 */
export const RECONCILE_CLAIM = "reconcile";
/**
 * The claim type that reports one judge's calibration
 * (spec/evidence-result-v0.md section 4.1, normative from 2026-11-01). It
 * adds no body: the row is a requirement row whose evidence[] cites exactly
 * one `calibration-summary/v1` record and otherwise only `human-rating/v1`
 * records. A claim whose cited records say otherwise is failed (see
 * `calibrationFailure`).
 */
export const CALIBRATION_CLAIM = "calibration";
/** The claim types of this schema revision; any other renders as unrecognized. */
const KNOWN_CLAIM_TYPES: ReadonlySet<string> = new Set([
  REQUIREMENT_CLAIM,
  RECONCILE_CLAIM,
  CLOSE_CLAIM,
  CALIBRATION_CLAIM,
]);
/** The six tally keys, keyed as schemas/judge/close-v1.json keys them. */
export const RECONCILE_TALLY_KEYS = Object.freeze([
  "matched",
  "a_only",
  "b_only",
  "conflicting",
  "insufficient",
  "unresolved",
] as const);
export type ReconcileTallyKey = (typeof RECONCILE_TALLY_KEYS)[number];
export const STATES_OF_RECORD = Object.freeze(["A", "B", "none"] as const);
export type StateOfRecord = (typeof STATES_OF_RECORD)[number];
export const CLOSE_STATES = Object.freeze([
  "UNILATERAL",
  "AGREED",
  "CONTESTED",
] as const);
export type CloseState = (typeof CLOSE_STATES)[number];
/** The two link types that make a Close's state (evidence-layer draft, "Reconcile and Close"). */
export const CLOSE_LINK_TYPES = Object.freeze([
  "acknowledges",
  "rebuts",
] as const);
export type CloseLinkType = (typeof CLOSE_LINK_TYPES)[number];

/**
 * Where a drawn close state came from: `recomputed` when the cited Close
 * is a record in this bundle and its inbound links were read;
 * `producer-asserted` when it is not, so the Result's own value is all
 * there is -- drawn only under that marker, never bare.
 */
export type CloseDerivation = "recomputed" | "producer-asserted";

export interface CloseLink {
  readonly type: CloseLinkType;
  /** The capsule id of the record carrying the link. */
  readonly recordId: string;
  /** The linking record header's `book_id`; absent when the header names none. */
  readonly bookId?: string;
  /**
   * The linking record's signer: its local Producer Envelope `key_id`
   * (draft-mih-scitt-agent-action-capsule-04 section capsule_id -- the
   * envelope field a local composite carries beside `signature`, excluded
   * from the capsule id). Absent when the record carries none.
   */
  readonly keyId?: string;
  /**
   * Present with `keyId`. True only when the record's local Producer
   * Envelope (`signature`, the COSE_Sign1 over its capsule id) verifies,
   * with this module's own `verifyProducerEnvelope`, over the record's
   * RECOMPUTED capsule id, and its protected `kid` -- the raw Ed25519
   * public key -- is `keyId`. False: a stated key_id (not verified), which
   * never satisfies the different-key condition.
   */
  readonly keyVerified?: boolean;
  /**
   * True when this runtime has no Ed25519 (no SubtleCrypto outside a secure
   * context), so the envelope was not checked at all; `keyVerified` is then
   * false. Absent otherwise.
   */
  readonly keyNotChecked?: true;
}

/** The label a view draws beside a key_id whose signature did not verify. */
export const UNVERIFIED_KEY_LABEL = "stated key_id (not verified)";

/**
 * An inbound acknowledges/rebuts link that made no state: it is not from
 * the counterparty (maintainer's third pass, 2026-09-29). `reason` says
 * which of the three parts failed, for the reader.
 */
export interface IgnoredCloseLink extends CloseLink {
  readonly reason: string;
}

export interface ResultClose {
  readonly closeRef: string;
  /** The cited Close's own `book_id` (its header's); absent when it names none, and then no link counts. */
  readonly bookId?: string;
  /** The cited Close's signer key (its local `key_id`); absent when it carries none, and then no link counts. */
  readonly keyId?: string;
  /** Present with `keyId`: whether the Close's own Producer Envelope verifies under it. When false, no link counts. */
  readonly keyVerified?: boolean;
  /** True when this runtime could not check the Close's Producer Envelope at all (no Ed25519). */
  readonly keyNotChecked?: true;
  readonly period?: { readonly start: string; readonly end: string };
  /** The state the Result wrote. Never drawn as the state when `derived` disagrees. */
  readonly asserted: CloseState;
  /** The state this bundle's links read at `closeRef`; absent when the Close is not supplied. */
  readonly derived?: CloseState;
  /** The state a view draws: `derived` when known, else `asserted`. */
  readonly state: CloseState;
  readonly derivation: CloseDerivation;
  /** `derived` is known and differs from `asserted`. */
  readonly stateMismatch: boolean;
  /**
   * The state is AGREED or CONTESTED by this bundle's links, but
   * `peer_close_ref` is not a record carrying that link.
   */
  readonly peerRefMismatch: boolean;
  readonly peer?: string;
  readonly peerCloseRef?: string;
  /**
   * Every COUNTERPARTY acknowledges/rebuts link this bundle makes to
   * `closeRef` -- the links the state is read from. A link counts only
   * when the linking record (1) carries a `book_id` that differs from the
   * Close's, (2) that `book_id` is the claim's named `peer`, and (3) it is
   * signed under a different, VERIFIED `key_id` than the Close
   * (maintainer's third and fourth passes, 2026-09-29: neither book nor
   * key alone is enough; a key_id counts only when the record's Producer
   * Envelope verifies under it). A Close with no `book_id`, or no verified
   * `key_id`, takes no link at all.
   */
  readonly links: readonly CloseLink[];
  /** Every other inbound acknowledges/rebuts link, with why it made no state. */
  readonly ignored: readonly IgnoredCloseLink[];
}

export interface ResultReconcile {
  readonly joinKey: string;
  readonly peer: string;
  readonly period: { readonly start: string; readonly end: string };
  readonly tallies: Readonly<Record<ReconcileTallyKey, number>>;
  readonly stateOfRecord: StateOfRecord;
}

/** Which rule failed a claim, for the row's `data-failed` attribute. */
export type ClaimFailure =
  | "sufficiency"
  | "close_state"
  | "evidence"
  | "peer_close_ref"
  | "calibration";

/**
 * `supported`: every cited evidence digest names a record supplied in the
 * bundle. `unsupported`: at least one does not, or the claim cites nothing
 * -- a claim that cannot be traced to evidence in this bundle.
 */
export type ClaimSupport = "supported" | "unsupported";

export interface ClaimEvidenceRef {
  readonly digest: string;
  /** True when a record with this capsule_id is supplied in the bundle. */
  readonly resolved: boolean;
}

export interface ClaimProofRef {
  readonly kind: ProofKind;
  readonly digest: string;
}

export interface ClaimPresentation {
  readonly kind: "disclosure" | "analysis" | "story";
  readonly status: EvidenceStatus;
  readonly summary?: string;
  readonly narrative?: string;
  readonly evidence?: readonly string[];
}

/**
 * spec/evidence-result-v0.md section 4.4's registry: each registered `reason`
 * token and its kind. A `finding` names a check that failed (a renderer
 * SHOULD show it as a warning); a `setting` names the trust configuration
 * the producer evaluated with (shown neutrally).
 */
export const REASON_KINDS: Readonly<Record<string, "finding" | "setting">> =
  Object.freeze({
    capsule_signature_did_not_verify: "finding",
    capsule_signer_not_trusted: "setting",
    counterparty_leg_signature_did_not_verify: "finding",
    counterparty_leg_signer_not_trusted: "setting",
  });

/**
 * A `reason` token's kind: its registry row's, or `unregistered` for a token
 * this revision does not list (a document written under a later revision),
 * which a renderer shows raw and neutrally, never as a finding.
 */
export type ReasonKind = "finding" | "setting" | "unregistered";

/**
 * How a Bundle carried beside a Result stands to a claim's `subject_bundle`
 * (spec section 4.5): `matched` (its bundle digest is the one named),
 * `different` (another Bundle: never show it as this claim's),
 * `not_carried` (the claim names a Bundle and none is carried) or
 * `unbound` (the claim names none: the member binds nothing). A `matched`
 * Bundle is still verified on its own; a match is not a pass. That a view
 * held a Bundle back by disclosure policy is the view's statement, which the
 * caller words; the Result does not carry it.
 */
export type SubjectBundleBinding =
  | "matched"
  | "different"
  | "not_carried"
  | "unbound";

/**
 * Compare a carried Bundle (or none) with a claim's `subject_bundle` digest
 * (`ResultClaim.subjectBundle`), by the Bundle's bundle digest
 * (`bundleDigest`: SHA-256 of its JCS form without `countersignatures`).
 */
export async function subjectBundleBinding(
  subjectBundle: string | undefined,
  carried: Record<string, unknown> | undefined,
): Promise<SubjectBundleBinding> {
  if (subjectBundle === undefined) return "unbound";
  if (carried === undefined) return "not_carried";
  return (await bundleDigest(carried)) === subjectBundle
    ? "matched"
    : "different";
}

export interface ResultClaim {
  readonly id: string;
  /**
   * The claim `type` as written, or `requirement` when absent. `recognized`
   * is false for any other value, and for a `close` or `reconcile` claim
   * whose body this module cannot read (which is also `failed`): the row is
   * still built, with its axes, and the view labels it `unrecognized`.
   */
  readonly type: string;
  readonly recognized: boolean;
  readonly contractRef: string;
  readonly requirementRef: string;
  readonly tier: Tier;
  readonly grade: Grade;
  readonly sufficiency: Sufficiency;
  readonly verdict: Verdict;
  /**
   * Copied from the contract requirement (spec sections 4.2, 4.3), never
   * verified here: whether the requirement allows `out_of_scope`, and the
   * date it applies from.
   */
  readonly outOfScopeAllowed: boolean;
  readonly appliesFrom?: string;
  /**
   * `appliesFrom` is after the as-of date (`asOfDate`): the claim's
   * verdict is readiness only, in no bucket and outside the population.
   */
  readonly later: boolean;
  /**
   * The producer's statement of why the claim is unavailable or its grade
   * stopped short of `countersigned` (spec section 4.4), with its kind.
   * Display-only: nothing in this module reads it. A renderer labels it as
   * the producer's statement.
   */
  readonly reason?: string;
  readonly reasonKind?: ReasonKind;
  /**
   * `subject_bundle.digest` (spec section 4.5): the bundle digest of the
   * Evidence Bundle the producer names as showing this claim's subject.
   * Display-only: nothing in this module reads it. Compare a carried Bundle
   * with `subjectBundleBinding`.
   */
  readonly subjectBundle?: string;
  readonly support: ClaimSupport;
  readonly evidence: readonly ClaimEvidenceRef[];
  /** The cited digests no supplied record carries, in citation order. */
  readonly missing: readonly string[];
  readonly proofs: readonly ClaimProofRef[];
  readonly presentation: ClaimPresentation;
  /** Present on a recognized `close` claim. */
  readonly close?: ResultClose;
  /** Present on a recognized `reconcile` claim. */
  readonly reconcile?: ResultReconcile;
  /**
   * The claim FAILED verification (maintainer's second and third passes,
   * 2026-09-28 / 2026-09-29). A close claim fails when its close state,
   * recomputed from this bundle's counterparty links, is not the state the
   * Result asserts; or `close_ref` / `peer_close_ref` is not among the
   * claim's `evidence[]` digests; or `peer_close_ref` is not the
   * counterparty record carrying the link that makes the recomputed state;
   * or it is AGREED or CONTESTED and names no peer or no `peer_close_ref`; or
   * it is CONTESTED and its verdict is `met`.
   * A reconcile claim fails when its sufficiency is not the one its tallies
   * give. A close or reconcile claim whose body cannot be read fails too, as
   * does a claim that carries the body of another type. A calibration claim
   * fails when its cited records are not those its type allows (`failedOn`
   * names the rule). A claim of a type this module does not know fails by the
   * rules of the `reconcile` or `close` body it carries. A failed claim's
   * `sufficiency` and `verdict` are the producer's words and are never
   * drawn as the claim's; it is counted under `bucketCounts.failed`, never
   * under its stated verdict.
   */
  readonly failed: boolean;
  /** Why the claim failed, for the reader; absent when it stands. */
  readonly failure?: string;
  /** The first rule that failed it; absent when it stands. */
  readonly failedOn?: ClaimFailure;
}

export interface ResultCoverage {
  readonly evaluatedPopulation: number;
  readonly excludedNotApplicable: number;
  readonly unknownCount: number;
  /** The later claims (spec section 4.3); absent when none is later. */
  readonly notYetInForce?: number;
}

/** One requirement of one contract version, as a claim names it (spec section 3). */
export interface ResultRequirementRef {
  readonly contractRef: string;
  readonly requirementRef: string;
}

export interface ResultBuckets {
  readonly met: readonly string[];
  readonly notMet: readonly string[];
  readonly notEvaluable: readonly string[];
  /** Present exactly when the contract switches `out_of_scope` on. */
  readonly outOfScope?: readonly string[];
}

/**
 * Per-bucket headline counts, recomputed from the claims' own verdicts --
 * over the claims that stand. A claim that FAILED verification (see
 * `ResultClaim.failed`) is counted under `failed` and under no verdict.
 */
export interface ResultBucketCounts {
  readonly met: number;
  readonly notMet: number;
  readonly notEvaluable: number;
  /** Present exactly when the Result carries the fourth bucket. */
  readonly outOfScope?: number;
  readonly failed: number;
}

export type CountField =
  | "evaluated_population"
  | "unknown_count"
  | "not_yet_in_force"
  | "buckets.met"
  | "buckets.not_met"
  | "buckets.not_evaluable"
  | "buckets.out_of_scope";

/** A headline number the producer stated that the claims do not bear out. */
export interface CountMismatch {
  readonly field: CountField;
  readonly stated: number;
  readonly recomputed: number;
}

export interface RecomputedCounts {
  /**
   * `evaluatedPopulation` and `unknownCount` are recomputed from the
   * claims (the claim count; claims whose sufficiency is UNKNOWN).
   * `excludedNotApplicable` is carried as stated: evaluations excluded as
   * not applicable are outside the evaluated population by construction
   * and are never claims, so the document holds nothing to recount them
   * from -- the view says so beside the number.
   */
  readonly coverage: ResultCoverage;
  readonly bucketCounts: ResultBucketCounts;
  readonly mismatches: readonly CountMismatch[];
}

/** See `CitedRecord.stated`. */
export interface StatedTimes {
  readonly timestamp?: string;
  readonly provenanceMode?: ObjectValue;
}

function statedTimes(capsule: ObjectValue): StatedTimes {
  const timestamp = asString(capsule.timestamp);
  const provenanceMode = isObject(capsule.provenance_mode)
    ? capsule.provenance_mode
    : undefined;
  return {
    ...(timestamp === undefined ? {} : { timestamp }),
    ...(provenanceMode === undefined ? {} : { provenanceMode }),
  };
}

/** A record reachable from a claim's evidence, resolved from this bundle. */
export interface CitedRecord extends RecordTimes {
  readonly capsuleId: string;
  readonly agentInput: DisclosureResolution;
  /**
   * Present only when this record is an evidence-book `published_capsule`
   * record whose header is disclosed: the agent_input original of the capsule
   * that record carries (see `resolveCarriedInput`). For such a record
   * `agentInput` is the book's header, never the capsule's own input, so a
   * reader that wants what the capsule sealed reads this instead.
   */
  readonly carriedInput?: DisclosureResolution;
  /**
   * Present only when the claim cited this capsule by its own id and the
   * bundle supplies it as an evidence-book record that carries it (a
   * disclosed `published_capsule` header whose `subject_ref` is that id):
   * the book record's own id, under which the bundle's records, memberships
   * and disclosures hold it. `capsuleId` stays the id the claim cited.
   */
  readonly bookRecordId?: string;
  /**
   * For an evidence-book `published_capsule` record: the id of the capsule it
   * carries and that capsule's agent_input commitment, present only when the
   * capsule bytes match their commitment and the recomputed id equals both
   * `capsule_id` and the header's `subject_ref` (see
   * `carriedCapsuleCommitment`). Present even when the original itself is
   * not carried, so two records can be shown to commit to the same input.
   */
  readonly carriedCapsuleId?: string;
  readonly carriedInputDigest?: string;
  /**
   * The carried capsule's own `action_id`, as it states it, under the same
   * checks as `carriedCapsuleId` (absent when they fail or it states none).
   * It is what the capsule declares itself to be (a benchmark case capsule
   * is `urn:<benchmark>:<domain>:task-N:trial-T`), so a reader can tell a
   * case capsule from a report, policy or rubric capsule without its
   * input being disclosed.
   */
  readonly carriedActionId?: string;
  /**
   * The occurrence-time fields the capsule itself states, verbatim, never
   * parsed or assigned a zone: its `timestamp` and, when present, its
   * `provenance_mode` block (AAC -05 "Provenance mode and backfilled
   * records"). For an evidence-book record these are the CARRIED capsule's,
   * read only when `carriedCapsuleCommitment`'s checks pass -- the book
   * record's own timestamp is when the book took it in, never when the
   * action happened. For a plain record they are the record's own. Absent
   * for a book record whose carried capsule does not check out.
   */
  readonly stated?: StatedTimes;
  readonly agentOutput: DisclosureResolution;
  /** The digests the record committed to, so a withheld member shows its digest. */
  readonly agentInputDigest?: string;
  readonly agentOutputDigest?: string;
  readonly logCoordinates?: ResolvedLogCoordinates;
  /** Capsule ids this record cites `acted_on`, as written; not all resolve. */
  readonly cites: readonly string[];
}

export interface ResultRoot extends RecordTimes {
  readonly capsuleId: string;
  /** The disclosed member that carried the Result document. */
  readonly member: DisclosureField;
  /** Whether that member was the document itself or a book record header. */
  readonly form: ResultRootForm;
  readonly generatedAt: string;
  /**
   * `applicability_as_of` (spec section 4.3): the date the producer says
   * "in force" is judged against, present only when the document states
   * it. Stated by the producer, never verified here, and labeled as stated
   * by the producer. A view that shows it shows the UTC date of
   * `generatedAt` (`utcDateOf`) beside it, each labeled, never one in place
   * of the other.
   */
  readonly applicabilityAsOf?: string;
  /**
   * The coverage a view draws: `evaluatedPopulation` and `unknownCount`
   * recomputed from the claims, `excludedNotApplicable` as stated (see
   * `RecomputedCounts`). The producer's own numbers are `statedCoverage`.
   */
  readonly coverage: ResultCoverage;
  readonly statedCoverage: ResultCoverage;
  /**
   * `aggregate.coverage.requirements_covered` (spec section 3): the
   * requirements the run evaluated or excluded. A requirement outside it was
   * not run. Absent when the Result does not say, and then every requirement
   * of every cited contract counts as covered.
   */
  readonly requirementsCovered?: readonly ResultRequirementRef[];
  readonly buckets: ResultBuckets;
  /** Headline counts per bucket, from the claims' verdicts, never from `buckets`' lengths. */
  readonly bucketCounts: ResultBucketCounts;
  /** Every stated headline number the claims disagree with; empty on an honest Result. */
  readonly countMismatches: readonly CountMismatch[];
  readonly claims: readonly ResultClaim[];
  /** Every record reachable from a claim's evidence through `acted_on` citations. */
  readonly records: ReadonlyMap<string, CitedRecord>;
  readonly logCoordinates?: ResolvedLogCoordinates;
}

const oneOf = <T extends string>(
  values: readonly T[],
  value: unknown,
): value is T => typeof value === "string" && values.includes(value as T);

const nonEmptyString = (value: unknown): value is string =>
  typeof value === "string" && value.length > 0;

const CONTRACT_REF = /^[^@\s]+@[^@\s]+$/u;

const nonNegativeInteger = (value: unknown): value is number =>
  Number.isSafeInteger(value) && (value as number) >= 0;

function digestRefFindings(path: string, value: unknown): string[] {
  if (!isObject(value)) return [`${path}: not an object`];
  const findings: string[] = [];
  if (value.digest_alg !== "SHA-256") findings.push(`${path}.digest_alg`);
  if (!isHex64(value.digest)) findings.push(`${path}.digest`);
  return findings;
}

function presentationFindings(path: string, value: unknown): string[] {
  if (!isObject(value)) return [`${path}: not an object`];
  const findings: string[] = [];
  switch (value.kind) {
    case "disclosure":
      if (!oneOf(DISCLOSED_STATUSES, value.status))
        findings.push(`${path}.status: not a disclosable status`);
      if (!Array.isArray(value.evidence)) findings.push(`${path}.evidence`);
      else
        value.evidence.forEach((item, index) =>
          findings.push(
            ...digestRefFindings(`${path}.evidence[${index}]`, item),
          ),
        );
      break;
    case "analysis":
      if (!oneOf(EVIDENCE_STATUSES, value.status))
        findings.push(`${path}.status`);
      if (!nonEmptyString(value.summary)) findings.push(`${path}.summary`);
      break;
    case "story":
      if (!oneOf(EVIDENCE_STATUSES, value.status))
        findings.push(`${path}.status`);
      if (!nonEmptyString(value.narrative)) findings.push(`${path}.narrative`);
      break;
    default:
      findings.push(`${path}.kind: not disclosure, analysis, or story`);
  }
  return findings;
}

const CALENDAR_DATE = /^(\d{4})-(\d{2})-(\d{2})$/u;
// RFC 3339 section 5.6 with a required offset, read the same way by the
// schema checker (schemas/check_evidence_result_examples.py `_utc_date`).
// A leap second (60) is not accepted.
const RFC3339_WITH_OFFSET =
  /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:[Zz]|([+-])(\d{2}):(\d{2}))$/u;

/** Milliseconds since the epoch of a proleptic UTC calendar instant; years below 100 stay as written. */
function utcMillis(
  year: number,
  month: number,
  day: number,
  hours = 0,
  minutes = 0,
  seconds = 0,
): number {
  const date = new Date(0);
  date.setUTCFullYear(year, month - 1, day);
  date.setUTCHours(hours, minutes, seconds, 0);
  return date.getTime();
}

function realDate(year: number, month: number, day: number): boolean {
  if (year < 1) return false;
  const date = new Date(utcMillis(year, month, day));
  return (
    date.getUTCFullYear() === year &&
    date.getUTCMonth() === month - 1 &&
    date.getUTCDate() === day
  );
}

/** `YYYY-MM-DD` naming a real calendar date (year 0001 on), as `applies_from` must. */
export function isCalendarDate(value: unknown): value is string {
  if (typeof value !== "string") return false;
  const match = CALENDAR_DATE.exec(value);
  if (match === null) return false;
  const [year, month, day] = match.slice(1).map(Number) as [
    number,
    number,
    number,
  ];
  return realDate(year, month, day);
}

/**
 * The UTC calendar date of an RFC 3339 date-time with an offset, as
 * `YYYY-MM-DD`; undefined when it is not one, including an impossible date
 * or time such as 2026-02-30 or 24:00 (spec section 4.3).
 */
export function utcDateOf(generatedAt: unknown): string | undefined {
  if (typeof generatedAt !== "string") return undefined;
  const match = RFC3339_WITH_OFFSET.exec(generatedAt);
  if (match === null) return undefined;
  const [year, month, day, hours, minutes, seconds] = match
    .slice(1, 7)
    .map(Number) as [number, number, number, number, number, number];
  const sign = match[7];
  const offsetHours = sign === undefined ? 0 : Number(match[8]);
  const offsetMinutes = sign === undefined ? 0 : Number(match[9]);
  if (
    !realDate(year, month, day) ||
    hours > 23 ||
    minutes > 59 ||
    seconds > 59 ||
    offsetHours > 23 ||
    offsetMinutes > 59
  )
    return undefined;
  const offset =
    (sign === "-" ? -1 : 1) * (offsetHours * 60 + offsetMinutes) * 60_000;
  const utc = new Date(
    utcMillis(year, month, day, hours, minutes, seconds) - offset,
  );
  // Before 0001-01-01 or after 9999-12-31 in UTC is no date this grammar
  // names (the schema checker refuses it too).
  if (utc.getUTCFullYear() < 1 || utc.getUTCFullYear() > 9999) return undefined;
  return [
    String(utc.getUTCFullYear()).padStart(4, "0"),
    String(utc.getUTCMonth() + 1).padStart(2, "0"),
    String(utc.getUTCDate()).padStart(2, "0"),
  ].join("-");
}

/**
 * The as-of date "in force" is judged against (spec section 4.3):
 * `applicability_as_of` when the document carries it, else the UTC date of
 * `generated_at`. Undefined when the date it needs does not parse.
 */
export function asOfDate(document: ObjectValue): string | undefined {
  if (Object.hasOwn(document, "applicability_as_of"))
    return isCalendarDate(document.applicability_as_of)
      ? document.applicability_as_of
      : undefined;
  return utcDateOf(document.generated_at);
}

/**
 * The ids of the later claims: `applies_from` after the as-of date
 * (`asOfDate`, spec section 4.3). Assumes a document whose dates parse.
 */
export function laterClaimIds(document: ObjectValue): ReadonlySet<string> {
  const asOf = asOfDate(document);
  const later = new Set<string>();
  if (asOf === undefined) return later;
  for (const claim of document.claims as ObjectValue[])
    if (typeof claim.applies_from === "string" && claim.applies_from > asOf)
      later.add(claim.id as string);
  return later;
}

function claimFindings(path: string, value: unknown): string[] {
  if (!isObject(value)) return [`${path}: not an object`];
  const findings: string[] = [];
  for (const member of CLAIM_REQUIRED)
    if (!Object.hasOwn(value, member))
      findings.push(`${path}.${member}: absent`);
  if (findings.length > 0) return findings;
  if (!nonEmptyString(value.id)) findings.push(`${path}.id`);
  if (
    typeof value.contract_ref !== "string" ||
    !CONTRACT_REF.test(value.contract_ref)
  )
    findings.push(`${path}.contract_ref: not <contract_id>@<version>`);
  if (!nonEmptyString(value.requirement_ref))
    findings.push(`${path}.requirement_ref`);
  if (!oneOf(TIERS, value.tier)) findings.push(`${path}.tier`);
  if (!oneOf(GRADES, value.grade)) findings.push(`${path}.grade`);
  if (!oneOf(SUFFICIENCIES, value.sufficiency))
    findings.push(`${path}.sufficiency`);
  if (!oneOf(VERDICTS, value.verdict)) findings.push(`${path}.verdict`);
  // The rule that binds the two axes (spec section 1): a verdict is met,
  // not_met or out_of_scope only under SATISFIED sufficiency, and
  // not_evaluable otherwise.
  if (oneOf(SUFFICIENCIES, value.sufficiency) && oneOf(VERDICTS, value.verdict))
    if (
      value.sufficiency === "SATISFIED"
        ? value.verdict === "not_evaluable"
        : value.verdict !== "not_evaluable"
    )
      findings.push(
        `${path}.verdict: ${value.verdict} is not a verdict under sufficiency ${value.sufficiency}`,
      );
  if (
    Object.hasOwn(value, "out_of_scope_allowed") &&
    value.out_of_scope_allowed !== true
  )
    findings.push(`${path}.out_of_scope_allowed: not true`);
  if (
    Object.hasOwn(value, "applies_from") &&
    (typeof value.applies_from !== "string" ||
      !CALENDAR_DATE.test(value.applies_from))
  )
    findings.push(`${path}.applies_from: not YYYY-MM-DD`);
  // Spec section 4.2: the requirement allows it, it is a requirement claim,
  // and it never reads as the NOT_APPLICABLE population exclusion.
  if (value.verdict === "out_of_scope") {
    if (value.out_of_scope_allowed !== true)
      findings.push(
        `${path}.verdict: out_of_scope where the requirement does not allow it`,
      );
    if (Object.hasOwn(value, "type") && value.type !== REQUIREMENT_CLAIM)
      findings.push(
        `${path}.verdict: out_of_scope on a ${String(value.type)} claim`,
      );
    if (
      isObject(value.presentation) &&
      value.presentation.status === "NOT_APPLICABLE"
    )
      findings.push(
        `${path}.presentation.status: NOT_APPLICABLE on an out_of_scope claim`,
      );
  }
  // The schema requires at least one entry (minItems, spec section 1). The
  // mirror deliberately admits an empty list: such a claim still renders,
  // with support `unsupported`, rather than failing the whole root.
  if (!Array.isArray(value.evidence)) findings.push(`${path}.evidence`);
  else
    value.evidence.forEach((item, index) =>
      findings.push(...digestRefFindings(`${path}.evidence[${index}]`, item)),
    );
  // Spec section 4.5: at most one digest-ref.
  if (Object.hasOwn(value, "subject_bundle"))
    findings.push(
      ...digestRefFindings(`${path}.subject_bundle`, value.subject_bundle),
    );
  if (!Array.isArray(value.proofs)) findings.push(`${path}.proofs`);
  else
    value.proofs.forEach((item, index) => {
      const itemPath = `${path}.proofs[${index}]`;
      findings.push(...digestRefFindings(itemPath, item));
      if (isObject(item) && !oneOf(PROOF_KINDS, item.kind))
        findings.push(`${itemPath}.kind`);
    });
  findings.push(
    ...presentationFindings(`${path}.presentation`, value.presentation),
  );
  return findings;
}

/**
 * A structural mirror of schemas/evidence-result-v0.json, not a JSON Schema
 * validation. It checks: the document's top-level members (the schema closes
 * the document, so a key outside `RESULT_MEMBERS` that does not begin with
 * `EXTENSION_PREFIX` is a finding); required
 * members, closed vocabularies (enums, consts) and the sufficiency/verdict
 * if-then on the closed objects it mirrors -- claims, carriers, digest and
 * proof refs, `aggregate`, coverage and buckets; and the two cross-element
 * rules spec section 4 makes a verifier's duty: claim ids are unique, and
 * every bucket entry names a claim whose verdict is that bucket; and section
 * 3's `requirements_covered` rules, when the member is present: each pair
 * listed once, every claimed requirement listed, and the listed requirements
 * no claim cites at most `excluded_not_applicable`; and section 7.3's
 * `plan_ref` and `dataset_ref`, digest refs present together. Below the
 * top level it is open-world on additional keys. `view` and the PROPOSED
 * `coverage_report` (spec section 7.1) are not checked, and a claim's
 * `subject_bundle` (section 4.5), when present, is checked as one digest ref;
 * `generated_at` is checked as a string, not as a date-time. Empty findings
 * mean the document passed this mirror -- nothing more.
 */
export function validateEvidenceResult(value: unknown): string[] {
  if (!isObject(value)) return ["result: not an object"];
  const findings: string[] = [];
  for (const key of Object.keys(value))
    if (
      !key.startsWith(EXTENSION_PREFIX) &&
      !RESULT_MEMBERS.includes(key as (typeof RESULT_MEMBERS)[number])
    )
      findings.push(`${key}: not a member of an Evidence Result v0`);
  if (value.result_version !== RESULT_VERSION)
    findings.push(`result_version: not ${RESULT_VERSION}`);
  if (typeof value.generated_at !== "string") findings.push("generated_at");
  if (!Array.isArray(value.claims) || value.claims.length === 0)
    findings.push("claims: not a non-empty array");
  else
    value.claims.forEach((claim, index) =>
      findings.push(...claimFindings(`claims[${index}]`, claim)),
    );
  const aggregate = isObject(value.aggregate) ? value.aggregate : undefined;
  if (aggregate === undefined) findings.push("aggregate: not an object");
  const coverage = isObject(aggregate?.coverage)
    ? aggregate.coverage
    : undefined;
  if (coverage === undefined)
    findings.push("aggregate.coverage: not an object");
  else
    for (const member of [
      "evaluated_population",
      "excluded_not_applicable",
      "unknown_count",
    ])
      if (!nonNegativeInteger(coverage[member]))
        findings.push(
          `aggregate.coverage.${member}: not a non-negative integer`,
        );
  if (
    coverage !== undefined &&
    Object.hasOwn(coverage, "not_yet_in_force") &&
    !nonNegativeInteger(coverage.not_yet_in_force)
  )
    findings.push(
      "aggregate.coverage.not_yet_in_force: not a non-negative integer",
    );
  if (
    coverage !== undefined &&
    Object.hasOwn(coverage, "requirements_covered") &&
    (!Array.isArray(coverage.requirements_covered) ||
      !coverage.requirements_covered.every(
        (entry) =>
          isObject(entry) &&
          typeof entry.contract_ref === "string" &&
          CONTRACT_REF.test(entry.contract_ref) &&
          nonEmptyString(entry.requirement_ref),
      ))
  )
    findings.push(
      "aggregate.coverage.requirements_covered: not an array of (contract_ref, requirement_ref) pairs",
    );
  // Spec section 7.3: plan_ref and dataset_ref are digest refs, both or
  // neither.
  for (const member of ["plan_ref", "dataset_ref"])
    if (Object.hasOwn(value, member))
      findings.push(...digestRefFindings(member, value[member]));
  if (Object.hasOwn(value, "plan_ref") !== Object.hasOwn(value, "dataset_ref"))
    findings.push("plan_ref, dataset_ref: one is present without the other");
  const buckets = isObject(aggregate?.buckets) ? aggregate.buckets : undefined;
  if (buckets === undefined) findings.push("aggregate.buckets: not an object");
  else {
    for (const member of REQUIRED_BUCKETS)
      if (
        !Array.isArray(buckets[member]) ||
        !buckets[member].every(nonEmptyString)
      )
        findings.push(`aggregate.buckets.${member}: not an array of claim ids`);
    if (
      Object.hasOwn(buckets, "out_of_scope") &&
      (!Array.isArray(buckets.out_of_scope) ||
        !buckets.out_of_scope.every(nonEmptyString))
    )
      findings.push(
        "aggregate.buckets.out_of_scope: not an array of claim ids",
      );
  }
  if (findings.length > 0) return findings;

  const claimList = value.claims as ObjectValue[];
  // Spec section 4.2: the fourth bucket is there exactly when the contract
  // switches out_of_scope on.
  const switchedOn = claimList.some(
    (claim) => claim.out_of_scope_allowed === true,
  );
  if (switchedOn !== Object.hasOwn(buckets!, "out_of_scope"))
    findings.push(
      switchedOn
        ? "aggregate.buckets.out_of_scope: absent, but a claim allows out_of_scope"
        : "aggregate.buckets.out_of_scope: present, but no claim allows out_of_scope",
    );
  // Spec section 4.3: dates parse, and every claim of one requirement
  // carries the same copied facts.
  const dated = claimList.filter((claim) =>
    Object.hasOwn(claim, "applies_from"),
  );
  const statesAsOf = Object.hasOwn(value, "applicability_as_of");
  if (dated.length > 0 || statesAsOf) {
    const generated = utcDateOf(value.generated_at);
    if (generated === undefined)
      findings.push(
        statesAsOf
          ? "generated_at: not an RFC 3339 date-time with an offset, and applicability_as_of is stated"
          : "generated_at: not an RFC 3339 date-time with an offset, and a claim is dated",
      );
    if (statesAsOf && typeof value.applicability_as_of !== "string")
      findings.push("applicability_as_of: not a string");
    else if (statesAsOf && !isCalendarDate(value.applicability_as_of))
      findings.push(
        `applicability_as_of: ${JSON.stringify(value.applicability_as_of)} is not a calendar date`,
      );
    else if (
      statesAsOf &&
      generated !== undefined &&
      (value.applicability_as_of as string) > generated
    )
      findings.push(
        `applicability_as_of: ${String(value.applicability_as_of)} is after the UTC date of generated_at, ${generated}`,
      );
    dated.forEach((claim) => {
      if (!isCalendarDate(claim.applies_from))
        findings.push(
          `claims: ${String(claim.id)}.applies_from ${String(claim.applies_from)} is not a calendar date`,
        );
    });
  }
  const rows = new Map<string, ObjectValue[]>();
  for (const claim of claimList) {
    const key = JSON.stringify([claim.contract_ref, claim.requirement_ref]);
    rows.set(key, [...(rows.get(key) ?? []), claim]);
  }
  for (const [key, members] of rows)
    for (const member of ["out_of_scope_allowed", "applies_from"])
      if (new Set(members.map((claim) => String(claim[member]))).size > 1)
        findings.push(`claims: the claims of ${key} disagree on ${member}`);
  // Spec section 3: every claimed requirement is listed, each pair once, and
  // the listed requirements no claim cites are no more than the exclusions.
  if (Array.isArray(coverage!.requirements_covered)) {
    const listed = new Set<string>();
    for (const entry of coverage!.requirements_covered as ObjectValue[]) {
      const key = JSON.stringify([entry.contract_ref, entry.requirement_ref]);
      if (listed.has(key))
        findings.push(
          `aggregate.coverage.requirements_covered: ${key} is listed twice`,
        );
      listed.add(key);
    }
    for (const key of rows.keys())
      if (!listed.has(key))
        findings.push(
          `aggregate.coverage.requirements_covered: a claim cites ${key}, which it does not list`,
        );
    const unclaimed = [...listed].filter((key) => !rows.has(key)).length;
    if (unclaimed > (coverage!.excluded_not_applicable as number))
      findings.push(
        `aggregate.coverage.requirements_covered: ${unclaimed} listed requirement(s) no claim cites, but excluded_not_applicable is ${String(coverage!.excluded_not_applicable)}`,
      );
  }
  if (findings.length > 0) return findings;
  const later = laterClaimIds(value);
  // Spec section 4.3: not_yet_in_force is there exactly when a claim is
  // later. Its absence beside a later claim reads as a count mismatch
  // (recomputeCounts); its presence with none later is malformed.
  if (later.size === 0 && Object.hasOwn(coverage!, "not_yet_in_force"))
    findings.push(
      "aggregate.coverage.not_yet_in_force: present, but no claim is later",
    );

  const verdictById = new Map<string, string>();
  (value.claims as ObjectValue[]).forEach((claim, index) => {
    const id = claim.id as string;
    if (verdictById.has(id))
      findings.push(`claims[${index}].id: duplicate ${id}`);
    verdictById.set(id, claim.verdict as string);
  });
  const appearances = new Map<string, number>();
  let entries = 0;
  for (const member of VERDICTS)
    for (const id of (buckets![member] as string[] | undefined) ?? []) {
      entries += 1;
      appearances.set(id, (appearances.get(id) ?? 0) + 1);
      if (later.has(id))
        findings.push(
          `aggregate.buckets.${member}: ${id} is not yet in force and belongs in no bucket`,
        );
      else if (verdictById.get(id) !== member)
        findings.push(
          `aggregate.buckets.${member}: ${id} is not a claim with that verdict`,
        );
    }
  // The exact partition (2026-09-28): every in-force claim in exactly one
  // bucket, a later claim (spec section 4.3) in none, and exactly as many
  // entries as in-force claims. A claim in no bucket is a verdict the
  // headline hides; one in two is a verdict counted twice.
  for (const [id, verdict] of verdictById) {
    if (later.has(id)) continue;
    const count = appearances.get(id) ?? 0;
    if (count === 0)
      findings.push(
        `aggregate.buckets: ${id} (${verdict}) appears in no bucket`,
      );
    else if (count > 1)
      findings.push(
        `aggregate.buckets: ${id} appears ${count} times across the buckets`,
      );
  }
  const inForce = verdictById.size - later.size;
  if (entries !== inForce)
    findings.push(
      `aggregate.buckets: ${entries} entries for ${inForce} ${later.size > 0 ? "in-force claims" : "claims"}`,
    );
  return findings;
}

const countOf = (value: unknown): number =>
  nonNegativeInteger(value) ? value : 0;

/**
 * The headline numbers as the claims bear them out. Takes a document that
 * passed `validateEvidenceResult` and returns coverage and per-bucket
 * counts recomputed from `claims[]` -- the in-force claim count, their
 * UNKNOWN sufficiencies and verdicts, and the later claims (spec section
 * 4.3) -- beside a list of every stated number
 * that disagrees. `excluded_not_applicable` is carried as stated (no claim
 * backs it, by construction). Pure, so a disagreement the partition gate
 * makes unreachable through `buildResultRoot` is still provable here.
 *
 * `failed` names the claims that failed verification
 * (`ResultClaim.failed`). They stay in `evaluated_population` --
 * the producer did evaluate them -- but contribute to no verdict count and
 * to no `unknown_count`: their sufficiency and verdict are withheld, and
 * they are counted under `bucketCounts.failed` instead. A producer's
 * `buckets.met` that lists a failed claim therefore reads as a count
 * mismatch beside the recomputed `met`.
 */
export function recomputeCounts(
  document: ObjectValue,
  failed: ReadonlySet<string> = new Set(),
): RecomputedCounts {
  const claims = document.claims as ObjectValue[];
  const aggregate = document.aggregate as ObjectValue;
  const coverage = aggregate.coverage as ObjectValue;
  const buckets = aggregate.buckets as ObjectValue;
  const later = laterClaimIds(document);
  // Spec section 4.3: a later claim is readiness only, outside the
  // population and in no bucket.
  const inForce = claims.filter((claim) => !later.has(claim.id as string));
  const standing = inForce.filter((claim) => !failed.has(claim.id as string));
  const fourth = Object.hasOwn(buckets, "out_of_scope");
  const verdictCount = (verdict: Verdict): number =>
    standing.filter((claim) => claim.verdict === verdict).length;
  const stated: Partial<Record<CountField, number>> = {
    evaluated_population: countOf(coverage.evaluated_population),
    unknown_count: countOf(coverage.unknown_count),
    "buckets.met": (buckets.met as unknown[]).length,
    "buckets.not_met": (buckets.not_met as unknown[]).length,
    "buckets.not_evaluable": (buckets.not_evaluable as unknown[]).length,
  };
  const recomputed: Partial<Record<CountField, number>> = {
    evaluated_population: inForce.length,
    unknown_count: standing.filter((claim) => claim.sufficiency === "UNKNOWN")
      .length,
    "buckets.met": verdictCount("met"),
    "buckets.not_met": verdictCount("not_met"),
    "buckets.not_evaluable": verdictCount("not_evaluable"),
  };
  if (fourth) {
    stated["buckets.out_of_scope"] = (buckets.out_of_scope as unknown[]).length;
    recomputed["buckets.out_of_scope"] = verdictCount("out_of_scope");
  }
  if (later.size > 0 || Object.hasOwn(coverage, "not_yet_in_force")) {
    stated.not_yet_in_force = countOf(coverage.not_yet_in_force);
    recomputed.not_yet_in_force = later.size;
  }
  const mismatches: CountMismatch[] = [];
  for (const field of Object.keys(recomputed) as CountField[])
    if (stated[field] !== recomputed[field])
      mismatches.push({
        field,
        stated: stated[field]!,
        recomputed: recomputed[field]!,
      });
  return {
    coverage: {
      evaluatedPopulation: recomputed.evaluated_population!,
      excludedNotApplicable: countOf(coverage.excluded_not_applicable),
      unknownCount: recomputed.unknown_count!,
      ...(later.size > 0 ? { notYetInForce: later.size } : {}),
    },
    bucketCounts: {
      met: recomputed["buckets.met"]!,
      notMet: recomputed["buckets.not_met"]!,
      notEvaluable: recomputed["buckets.not_evaluable"]!,
      ...(fourth ? { outOfScope: recomputed["buckets.out_of_scope"]! } : {}),
      // A later claim that failed verification is still a failure: applicability
      // takes a claim out of the verdict counts, never out of verification.
      failed: claims.filter((claim) => failed.has(claim.id as string)).length,
    },
    mismatches,
  };
}

/**
 * The state a Close's inbound links read: any `rebuts` link makes it
 * CONTESTED; otherwise any `acknowledges` link makes it AGREED; neither
 * leaves it UNILATERAL (spec section 4.1 -- a standing rebuttal keeps a
 * Close out of AGREED whatever else links to it).
 */
export function deriveCloseState(links: readonly CloseLink[]): CloseState {
  if (links.some((link) => link.type === "rebuts")) return "CONTESTED";
  if (links.some((link) => link.type === "acknowledges")) return "AGREED";
  return "UNILATERAL";
}

/**
 * A `reconcile` body this module can read: every member present, the six
 * tallies integers >= 0, and `state_of_record` in its vocabulary.
 */
function reconcileBody(raw: ObjectValue): ResultReconcile | undefined {
  const body = raw.reconcile;
  if (!isObject(body)) return undefined;
  const { join_key, peer, period, tallies, state_of_record } = body;
  if (
    !nonEmptyString(join_key) ||
    !nonEmptyString(peer) ||
    !isObject(period) ||
    typeof period.start !== "string" ||
    typeof period.end !== "string" ||
    !isObject(tallies) ||
    !RECONCILE_TALLY_KEYS.every((key) => nonNegativeInteger(tallies[key])) ||
    !oneOf(STATES_OF_RECORD, state_of_record)
  )
    return undefined;
  return {
    joinKey: join_key,
    peer,
    period: { start: period.start, end: period.end },
    tallies: Object.fromEntries(
      RECONCILE_TALLY_KEYS.map((key) => [key, tallies[key] as number]),
    ) as Record<ReconcileTallyKey, number>,
    stateOfRecord: state_of_record,
  };
}

/**
 * The sufficiency a reconcile claim's tallies give (spec section 4.1):
 * INSUFFICIENT > 0 is GAP, else UNRESOLVED > 0 is UNKNOWN, else SATISFIED.
 */
function reconcileSufficiency(
  tallies: Readonly<Record<ReconcileTallyKey, number>>,
): Sufficiency {
  if (tallies.insufficient > 0) return "GAP";
  return tallies.unresolved > 0 ? "UNKNOWN" : "SATISFIED";
}

/** A `close` body this module can read: a state in the vocabulary and a Close cited by digest. */
function closeBody(
  raw: ObjectValue,
):
  | (ObjectValue & { close_state: CloseState; close_ref: ObjectValue })
  | undefined {
  const body = raw.close;
  if (
    !isObject(body) ||
    !oneOf(CLOSE_STATES, body.close_state) ||
    !isObject(body.close_ref) ||
    !isHex64(body.close_ref.digest)
  )
    return undefined;
  return body as ObjectValue & {
    close_state: CloseState;
    close_ref: ObjectValue;
  };
}

/**
 * Every acknowledges/rebuts link the bundle's records make, keyed by the
 * target digest. Links are read from each record's disclosed `agent_input`
 * when it is an evidence-book record header carrying `links[{type,
 * target}]`; a member that is withheld, or does not hash to its committed
 * digest, contributes nothing.
 */
async function inboundCloseLinks(
  context: VerifiedBundleContext,
): Promise<ReadonlyMap<string, readonly CloseLink[]>> {
  const inbound = new Map<string, CloseLink[]>();
  for (const record of context.records) {
    const header = verifiedPayload(context, record.capsule_id, "agent_input");
    if (!isObject(header) || !Array.isArray(header.links)) continue;
    const bookId = asString(header.book_id);
    const signer = await signerOf(record);
    for (const link of header.links) {
      if (!isObject(link) || !oneOf(CLOSE_LINK_TYPES, link.type)) continue;
      const target = asString(link.target);
      if (target === undefined) continue;
      const list = inbound.get(target) ?? [];
      list.push({
        type: link.type,
        recordId: record.capsule_id,
        ...(bookId === undefined ? {} : { bookId }),
        ...signer,
      });
      inbound.set(target, list);
    }
  }
  return inbound;
}

/**
 * A record's signer as the bundle model exposes it: the local Producer
 * Envelope `key_id` carried beside `signature` on a composite capsule
 * (excluded from the capsule id, capsule-05 check 2) -- the Ed25519 public
 * key, 64 hex -- and whether it is VERIFIED (maintainer's fourth pass,
 * 2026-09-29: "verify the signature under key_id, or label it 'stated
 * key_id (not verified)' and don't let it pass the check"). The key
 * material travels with the record: the envelope's protected `kid` is the
 * raw public key. So `keyVerified` is true only when (a) `signature` is
 * hex, (b) the record's capsule id recomputes to the carried one, (c)
 * `verifyProducerEnvelope` accepts the envelope over that id, and (d) the
 * envelope's `kid` is `key_id`. Anything else -- no signature, a
 * signature by another key, an envelope over another id, a runtime
 * without Ed25519 WebCrypto -- is a stated key_id, never a verified one.
 */
async function signerOf(record: RecordWithId): Promise<{
  readonly keyId?: string;
  readonly keyVerified?: boolean;
  readonly keyNotChecked?: true;
}> {
  const keyId = record.key_id;
  if (typeof keyId !== "string" || !isHex64(keyId)) return {};
  // A runtime with no Ed25519 checks no envelope: a stated key_id, said as
  // not checked rather than as an envelope that does not verify.
  if (!(await probeEd25519()))
    return { keyId, keyVerified: false, keyNotChecked: true };
  return { keyId, keyVerified: await keyVerifies(record, keyId) };
}

const lowerHex = /^(?:[0-9a-f]{2})+$/u;

async function keyVerifies(
  record: RecordWithId,
  keyId: string,
): Promise<boolean> {
  const signature = record.signature;
  if (typeof signature !== "string" || !lowerHex.test(signature)) return false;
  let recomputed: string;
  try {
    recomputed = await computeCapsuleId(record as never);
  } catch (error) {
    rethrowComputationFailure(error);
    return false;
  }
  if (recomputed !== record.capsule_id) return false;
  const envelope = await verifyProducerEnvelope(
    recomputed,
    hexToBytes(signature),
  );
  if (!envelope.ok || envelope.publicKey === undefined) return false;
  const kid = Array.from(envelope.publicKey, (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");
  return kid === keyId;
}

/**
 * Split a Close's inbound links into the ones that make its state and the
 * ones that do not (maintainer's third pass, 2026-09-29: "neither book_id
 * nor signer alone is enough, since a producer can mint a second book or a
 * second key equally easily"). A link counts only when ALL of:
 *   (1) the linking record's `book_id` is present and differs from the
 *       Close's;
 *   (2) that `book_id` equals the claim's named `peer`;
 *   (3) the linking record's `key_id` is present, VERIFIED (its Producer
 *       Envelope verifies under it -- see `signerOf`), and differs from
 *       the Close's, which must itself be verified.
 * A Close with no `book_id`, or no verified `key_id`, takes no link:
 * nothing can be shown to be its counterparty. A linking record whose
 * key_id is only stated is ignored with the reason "stated key_id (not
 * verified)". AGREED therefore reads "acknowledged by
 * the named peer's book under a different key", never "by an independent
 * party", until the contract pins the peer's key.
 */
export function counterpartyLinks(
  close: {
    readonly bookId?: string;
    readonly keyId?: string;
    readonly keyVerified?: boolean;
    readonly keyNotChecked?: true;
  },
  peer: string | undefined,
  inbound: readonly CloseLink[],
): { readonly links: CloseLink[]; readonly ignored: IgnoredCloseLink[] } {
  const links: CloseLink[] = [];
  const ignored: IgnoredCloseLink[] = [];
  for (const link of inbound) {
    const reason =
      close.bookId === undefined
        ? "the cited Close names no book_id, so nothing can be its counterparty"
        : close.keyId === undefined
          ? "the cited Close carries no key_id, so no signer can be shown to differ from its own"
          : close.keyVerified !== true
            ? close.keyNotChecked === true
              ? `the cited Close's key_id is a ${UNVERIFIED_KEY_LABEL}: this viewer cannot check its Producer Envelope, so no signer can be shown to differ from its own`
              : `the cited Close's key_id is a ${UNVERIFIED_KEY_LABEL}: its Producer Envelope does not verify under it, so no signer can be shown to differ from its own`
            : link.bookId === undefined
              ? "the linking record names no book_id"
              : link.bookId === close.bookId
                ? "the linking record is from the Close's own book"
                : link.bookId !== peer
                  ? peer === undefined
                    ? "the claim names no peer, so no book can be the counterparty"
                    : `the linking record's book_id ${link.bookId} is not the claim's named peer ${peer}`
                  : link.keyId === undefined
                    ? "the linking record carries no key_id"
                    : link.keyVerified !== true
                      ? link.keyNotChecked === true
                        ? `${UNVERIFIED_KEY_LABEL}: this viewer cannot check the linking record's Producer Envelope`
                        : `${UNVERIFIED_KEY_LABEL}: the linking record's Producer Envelope does not verify under its key_id`
                      : link.keyId === close.keyId
                        ? "the linking record is signed under the Close's own key"
                        : undefined;
    if (reason === undefined) links.push(link);
    else ignored.push({ ...link, reason });
  }
  return { links, ignored };
}

const actedOnReferences = (record: RecordWithId): string[] =>
  Array.isArray(record.references)
    ? record.references.flatMap((reference) =>
        isObject(reference) &&
        reference.type === "agent-action-capsule" &&
        reference.citation_purpose === "acted_on" &&
        typeof reference.digest === "string"
          ? [reference.digest]
          : [],
      )
    : [];

/**
 * True when the bundle's root record discloses a member that names itself
 * an Evidence Result v0, in payload form (`result_version`) or book form
 * (a record header of `record_type: "evidence_result"`) -- the dispatch test
 * a viewer runs before choosing a root model. It says nothing about whether
 * the document (in book form, the header's `statement`) is well-formed;
 * `buildResultRoot` decides that and throws when it is not.
 */
export async function isResultRoot(
  context: VerifiedBundleContext,
): Promise<boolean>;
export async function isResultRoot(bundle: unknown): Promise<boolean>;
export async function isResultRoot(input: unknown): Promise<boolean> {
  return carriesResultDocument(await verifiedBundleContext(input));
}

/**
 * True when the context's root record (one whose identity verified)
 * discloses a member carrying an Evidence Result v0, in either form: the
 * root-document test behind both {@link isResultRoot} and the
 * `result_version` profile token of a presentation descriptor. Synchronous
 * and side-effect free; it does not check that the document is well-formed.
 */
export function carriesResultDocument(context: VerifiedBundleContext): boolean {
  return rootCarriesResult(context);
}

// Both kinds live with the extension interpreter table, so the table and
// this builder name the same strings; re-exported here unchanged.
export {
  AGENT_INPUT_ORIGINALS_EXTENSION,
  BOOK_PAYLOADS_EXTENSION,
} from "./extension-interpreters.js";
/** The evidence-book `record_type` of a record that carries a published capsule as its payloads. */
export const PUBLISHED_CAPSULE_RECORD_TYPE = "published_capsule";

function base64UrlBytes(value: string): Uint8Array | undefined {
  if (!/^[A-Za-z0-9_-]*$/u.test(value)) return undefined;
  try {
    const padded = `${value}${"=".repeat((4 - (value.length % 4)) % 4)}`;
    const binary = atob(padded.replaceAll("-", "+").replaceAll("_", "/"));
    return Uint8Array.from(binary, (char) => char.charCodeAt(0));
  } catch {
    return undefined;
  }
}

/**
 * The payload committed under `digest`: `absent` when the bundle supplies
 * nothing under it, `failed` when it supplies something that is not
 * base64url or does not hash to the commitment, else the checked bytes.
 */
async function bookPayload(
  payloads: ObjectValue,
  digest: string,
): Promise<"absent" | "failed" | Uint8Array> {
  if (!Object.hasOwn(payloads, digest)) return "absent";
  const encoded = asString(payloads[digest]);
  if (encoded === undefined) return "failed";
  const bytes = base64UrlBytes(encoded);
  if (bytes === undefined) return "failed";
  return (await sha256Hex(bytes)) === digest ? bytes : "failed";
}

/** The payload bytes committed under `digest`, only when they hash to it. */
async function verifiedBookPayload(
  payloads: ObjectValue,
  digest: string,
): Promise<Uint8Array | undefined> {
  const payload = await bookPayload(payloads, digest);
  return typeof payload === "string" ? undefined : payload;
}

/**
 * The agent_input original of the capsule an evidence-book
 * `published_capsule` record carries, resolved from the bundle's
 * `evidencebook/payloads` extension. `undefined` when `header` is not such a
 * record's header. Every link is checked, none is taken on the producer's
 * word: the header (already matched to the record's committed digest by
 * the verifier, via the context's resolved disclosures) commits to the carried capsule's bytes as its first
 * payload; those bytes must hash to that commitment, decode as a capsule whose
 * recomputed capsule id equals both its stated `capsule_id` and the header's
 * `subject_ref`; and an original is `disclosed` only when some other payload
 * the header commits to hashes to its commitment AND its JSON-DIGEST equals
 * the capsule's own `agent_input_digest`. A capsule published before the book
 * carried originals (two payloads, capsule and producer envelope) resolves
 * `withheld`; a broken link resolves `disclosure_mismatch`. A payload the
 * bundle supplies but that fails -- bytes that do not hash to their
 * commitment, or a JSON original whose JSON-DIGEST is not the capsule's
 * committed digest -- is a broken link, never `withheld`: only a payload the
 * bundle leaves out is withheld.
 */
/**
 * The capsule a `published_capsule` book header carries, checked link by link
 * (capsule bytes against their commitment, recomputed id against
 * `capsule_id` and `subject_ref`), and its recomputed id. Undefined when any
 * link fails or the header is not a published capsule. It asks nothing of the
 * capsule's commitments, so a carried capsule with no `agent_input` digest
 * still has an id.
 */
async function carriedCapsuleId(
  header: unknown,
  payloads: ObjectValue,
): Promise<
  { capsule: ReturnType<typeof decodeCapsuleJson>; id: string } | undefined
> {
  if (!isObject(header) || header.record_type !== PUBLISHED_CAPSULE_RECORD_TYPE)
    return undefined;
  const commitments = Array.isArray(header.payload_commitments)
    ? header.payload_commitments.filter(isHex64)
    : [];
  const capsuleDigest = commitments[0];
  if (capsuleDigest === undefined) return undefined;
  const capsuleBytes = await verifiedBookPayload(payloads, capsuleDigest);
  if (capsuleBytes === undefined) return undefined;
  try {
    const capsule = decodeCapsuleJson(capsuleBytes);
    const id = await computeCapsuleId(capsule);
    if (id !== capsule.capsule_id || id !== header.subject_ref)
      return undefined;
    return { capsule, id };
  } catch (error) {
    rethrowComputationFailure(error);
    return undefined;
  }
}

/**
 * The capsule a `published_capsule` book header carries, checked as
 * `carriedCapsuleId` checks it: its id and its agent_input commitment.
 * Undefined when any link fails, or when the capsule commits no agent_input
 * digest.
 */
export async function carriedCapsuleCommitment(
  header: unknown,
  payloads: ObjectValue,
): Promise<
  | {
      capsuleId: string;
      inputDigest: string;
      stated: StatedTimes;
      actionId?: string;
    }
  | undefined
> {
  const carried = await carriedCapsuleId(header, payloads);
  if (carried === undefined) return undefined;
  const { capsule, id } = carried;
  const committed = committedDigest(
    capsule as unknown as RecordWithId,
    "agent_input",
  );
  const actionId = asString((capsule as unknown as ObjectValue).action_id);
  return isHex64(committed)
    ? {
        capsuleId: id,
        inputDigest: committed,
        stated: statedTimes(capsule as unknown as ObjectValue),
        ...(actionId === undefined ? {} : { actionId }),
      }
    : undefined;
}

/** Whether a value was supplied: an original, or a JSON payload (the producer
 * envelope, the other payload a record carries, is not JSON), or `failed` for
 * a payload that is not base64url or not the bytes committed. */
async function attachedOrPayload(
  originals: ObjectValue,
  payloads: ObjectValue,
  capsuleId: string,
  commitments: readonly string[],
): Promise<boolean | "failed"> {
  let supplied = asString(originals[capsuleId]) !== undefined;
  for (const digest of commitments.slice(1)) {
    const bytes = await bookPayload(payloads, digest);
    if (bytes === "absent") continue;
    if (bytes === "failed") return "failed";
    try {
      JSON.parse(utf8JsonText(bytes));
      supplied = true;
    } catch {
      continue;
    }
  }
  return supplied;
}

export async function resolveCarriedInput(
  header: unknown,
  payloads: ObjectValue,
  originals: ObjectValue = {},
): Promise<DisclosureResolution | undefined> {
  if (!isObject(header) || header.record_type !== PUBLISHED_CAPSULE_RECORD_TYPE)
    return undefined;
  const commitments = Array.isArray(header.payload_commitments)
    ? header.payload_commitments.filter(isHex64)
    : [];
  const capsuleDigest = commitments[0];
  if (capsuleDigest === undefined) return { state: "withheld" };
  const capsuleBytes = await verifiedBookPayload(payloads, capsuleDigest);
  if (capsuleBytes === undefined) return { state: "withheld" };
  let committed: string | undefined;
  let capsuleId: string;
  let mark: unknown;
  try {
    const capsule = decodeCapsuleJson(capsuleBytes);
    const id = await computeCapsuleId(capsule);
    if (id !== capsule.capsule_id || id !== header.subject_ref)
      return { state: "disclosure_mismatch" };
    capsuleId = id;
    mark = commitmentMark(capsule, "agent_input");
    committed = committedDigest(
      capsule as unknown as RecordWithId,
      "agent_input",
    );
  } catch (error) {
    rethrowComputationFailure(error);
    return { state: "disclosure_mismatch" };
  }
  if (!isHex64(committed)) return { state: "withheld" };
  if (unknownMark(mark)) {
    // Was a value supplied for it, as an original or a payload?
    const supplied = await attachedOrPayload(
      originals,
      payloads,
      capsuleId,
      commitments,
    );
    if (supplied === "failed") return { state: "disclosure_mismatch" };
    return supplied
      ? { state: "disclosure_unchecked", note: notCheckedText(mark) }
      : { state: "withheld", note: withheldUnknownText(mark) };
  }
  // A supplied payload that fails is a broken link, whether or not another
  // payload discloses: absent payloads are withheld, failing ones are not.
  let disclosed: unknown;
  let found = false;
  let failed = false;
  for (const digest of commitments.slice(1)) {
    const bytes = await bookPayload(payloads, digest);
    if (bytes === "absent") continue;
    if (bytes === "failed") {
      failed = true;
      continue;
    }
    let value: unknown;
    try {
      value = JSON.parse(utf8JsonText(bytes));
    } catch {
      continue; /* not JSON: the producer envelope */
    }
    const read = readDisclosed(mark, value);
    if (!read.ok) {
      failed = true; // refused by the mark: not compared
      continue;
    }
    let digestOfValue: string | undefined;
    try {
      digestOfValue = await jsonDigest(value);
    } catch (error) {
      rethrowComputationFailure(error);
      digestOfValue = undefined; /* JCS cannot render it */
    }
    if (digestOfValue === committed) {
      if (!found) disclosed = read.value;
      found = true;
    } else {
      failed = true; /* a JSON original that is not the committed preimage */
    }
  }
  if (failed) return { state: "disclosure_mismatch" };
  if (found) return { state: "disclosed", payload: disclosed };
  // An original attached at disclose time (AGENT_INPUT_ORIGINALS_EXTENSION),
  // keyed by the capsule id just recomputed: disclosed only when its
  // JSON-DIGEST is the capsule's committed agent_input_digest.
  const attached = asString(originals[capsuleId]);
  if (attached !== undefined) {
    const bytes = base64UrlBytes(attached);
    if (bytes === undefined) return { state: "disclosure_mismatch" };
    try {
      const value: unknown = JSON.parse(utf8JsonText(bytes));
      const read = readDisclosed(mark, value);
      // The mark is read first: what it refuses is not compared.
      if (read.ok && (await jsonDigest(value)) === committed)
        return { state: "disclosed", payload: read.value };
    } catch (error) {
      rethrowComputationFailure(error);
      /* not JSON, or JCS cannot render it */
    }
    return { state: "disclosure_mismatch" };
  }
  return { state: "withheld" };
}

// The record versions a calibration claim cites (section 4.1).
const CALIBRATION_SUMMARY_VERSION = "calibration-summary/v1";
const HUMAN_RATING_VERSION = "human-rating/v1";

/**
 * Why a calibration claim's cited records fail it (section 4.1, as Go's
 * `calibrationFindings`), or undefined: every cited digest names a record in
 * the bundle, every disclosed judge record is a `calibration-summary/v1` or a
 * `human-rating/v1` by its `record_version`, and exactly one is the summary.
 * A digest cited twice is one citation. A withheld record is checked only for
 * its presence. The judge record is what the cited record discloses: its
 * agent_input, or the carried capsule's for an evidence-book record. One
 * supplied but not matching its commitment, or a book record whose carried
 * capsule does not check out, is not withheld: it is a record of no kind.
 */
function calibrationFailure(
  evidence: readonly ClaimEvidenceRef[],
  records: ReadonlyMap<string, CitedRecord>,
): string | undefined {
  const findings: string[] = [];
  let summaries = 0;
  for (const digest of new Set(evidence.map((ref) => ref.digest))) {
    const record = records.get(digest);
    if (record === undefined) {
      findings.push(
        `evidence ${digest} names no record in this bundle, so its kind cannot be read`,
      );
      continue;
    }
    const input = record.carriedInput ?? record.agentInput;
    if (
      input.state === "withheld" &&
      (record.carriedInput === undefined ||
        record.carriedCapsuleId !== undefined)
    )
      continue;
    const kind =
      input.state === "disclosed" && isObject(input.payload)
        ? input.payload.record_version
        : undefined;
    if (kind === CALIBRATION_SUMMARY_VERSION) summaries += 1;
    else if (kind !== HUMAN_RATING_VERSION)
      findings.push(
        `evidence ${digest} is not a ${CALIBRATION_SUMMARY_VERSION} or ${HUMAN_RATING_VERSION} record`,
      );
  }
  if (summaries !== 1)
    findings.push(
      `the claim cites ${summaries} ${CALIBRATION_SUMMARY_VERSION} records; a calibration claim cites exactly one`,
    );
  return findings.length === 0 ? undefined : findings.join("; ");
}

/**
 * Build the Result-root model. Throws `EvidenceGraphError` when the bundle
 * has no root record, when no disclosed member of the root carries an
 * Evidence Result v0 in either form, or when the document fails
 * `validateEvidenceResult` -- in book form the findings are rooted at
 * `agent_input.statement`, so the error names the statement. Never throws
 * for a claim it does not understand: an unknown claim `type` is carried as
 * `recognized: false`, a `close` or `reconcile` claim whose body cannot be
 * read is carried as `recognized: false` and `failed`, and a claim whose evidence is not in the bundle is
 * carried as `unsupported`.
 */
export async function buildResultRoot(
  context: VerifiedBundleContext,
): Promise<ResultRoot>;
export async function buildResultRoot(bundle: unknown): Promise<ResultRoot>;
export async function buildResultRoot(input: unknown): Promise<ResultRoot> {
  const context = await verifiedBundleContext(input);
  // The gate refuses a bundle without records, or with disclosures that is
  // not an object, first.
  const gated = resultRootGate(context);
  const bundle = context.bundle as ObjectValue;
  const records = context.records;
  const rootRecord = gated.record;
  const carried = { member: gated.member, form: gated.form };
  const findings =
    carried.form === "book"
      ? validateEvidenceResult(gated.document).map(
          (finding) => `agent_input.statement.${finding}`,
        )
      : validateEvidenceResult(gated.document);
  if (findings.length > 0)
    throw new EvidenceGraphError(
      `root is not a Result v0: ${findings.join("; ")}`,
    );
  const document = gated.document as ObjectValue;

  const memberships = context.completeness.memberships;
  const recordsById = context.recordIndex;
  const bookPayloads =
    isObject(bundle.extensions) &&
    isObject(bundle.extensions[BOOK_PAYLOADS_EXTENSION])
      ? bundle.extensions[BOOK_PAYLOADS_EXTENSION]
      : {};
  const inputOriginals =
    isObject(bundle.extensions) &&
    isObject(bundle.extensions[AGENT_INPUT_ORIGINALS_EXTENSION])
      ? bundle.extensions[AGENT_INPUT_ORIGINALS_EXTENSION]
      : {};

  // A book bundle (capsulectl disclose on a jsonl profile) supplies a
  // published capsule as the evidence-book record that carries it, under
  // the BOOK record's id; a claim cites the capsule by its own id (what
  // `publish` returned and the producer recorded). The carried capsule's id
  // is never taken from the header's own `subject_ref` field directly --
  // that is a producer-asserted value a dishonest bundle could set to any
  // string, including a cited claim's evidence digest, with no carried
  // capsule to back it. `carriedCapsuleId` recomputes the id from the
  // carried capsule's own bytes (via `computeCapsuleId`) and only returns it
  // once that recomputed id equals both the capsule's own `capsule_id` and
  // the header's `subject_ref` -- the same check `resolveRecord` below
  // applies, through `carriedCapsuleCommitment`, to every OTHER use of a
  // carried capsule's id. It doesn't require an agent_input commitment, so a
  // carried capsule without one still resolves a claim that cites it. Built on first need: a payload-form bundle, where every
  // cited id is a record id, never pays for it.
  let carriersById: Map<string, RecordWithId> | undefined;
  const bookCarrier = async (id: string): Promise<RecordWithId | undefined> => {
    if (carriersById === undefined) {
      carriersById = new Map();
      for (const record of records) {
        const header = disclosureOf(context, record.capsule_id, "agent_input");
        if (
          header.state !== "disclosed" ||
          !isObject(header.payload) ||
          header.payload.record_type !== PUBLISHED_CAPSULE_RECORD_TYPE
        )
          continue;
        const carried = await carriedCapsuleId(header.payload, bookPayloads);
        if (carried !== undefined && !recordsById.has(carried.id))
          carriersById.set(carried.id, record);
      }
    }
    return carriersById.get(id);
  };

  const cited = new Map<string, CitedRecord>();
  const resolveRecord = async (
    id: string,
    carrier?: RecordWithId,
  ): Promise<void> => {
    if (cited.has(id)) return;
    const record = carrier ?? recordsById.get(id);
    if (record === undefined) return;
    const cites = actedOnReferences(record);
    const coordinates = logCoordinates(memberships, record.capsule_id);
    const agentInputDigest = committedDigest(record, "agent_input");
    const agentOutputDigest = committedDigest(record, "agent_output");
    const agentInput = disclosureOf(context, record.capsule_id, "agent_input");
    const carriedInput =
      agentInput.state === "disclosed"
        ? await resolveCarriedInput(
            agentInput.payload,
            bookPayloads,
            inputOriginals,
          )
        : undefined;
    const carriedCapsule =
      agentInput.state === "disclosed"
        ? await carriedCapsuleCommitment(agentInput.payload, bookPayloads)
        : undefined;
    cited.set(id, {
      capsuleId: id,
      ...(record.capsule_id === id ? {} : { bookRecordId: record.capsule_id }),
      agentInput,
      ...(carriedInput === undefined ? {} : { carriedInput }),
      ...(carriedCapsule === undefined
        ? {}
        : {
            carriedCapsuleId: carriedCapsule.capsuleId,
            carriedInputDigest: carriedCapsule.inputDigest,
            ...(carriedCapsule.actionId === undefined
              ? {}
              : { carriedActionId: carriedCapsule.actionId }),
          }),
      ...(carriedCapsule !== undefined
        ? { stated: carriedCapsule.stated }
        : agentInput.state === "disclosed" &&
            isObject(agentInput.payload) &&
            agentInput.payload.record_type === PUBLISHED_CAPSULE_RECORD_TYPE
          ? {}
          : { stated: statedTimes(record) }),
      agentOutput: disclosureOf(context, record.capsule_id, "agent_output"),
      ...(agentInputDigest === undefined ? {} : { agentInputDigest }),
      ...(agentOutputDigest === undefined ? {} : { agentOutputDigest }),
      ...(coordinates === undefined ? {} : { logCoordinates: coordinates }),
      cites,
      ...recordTimes(record),
    });
    for (const target of cites) await resolveRecord(target);
  };

  const hasCloseClaim = (document.claims as ObjectValue[]).some(
    (raw) => raw.type === CLOSE_CLAIM || Object.hasOwn(raw, "close"),
  );
  const inbound = hasCloseClaim
    ? await inboundCloseLinks(context)
    : new Map<string, readonly CloseLink[]>();

  const later = laterClaimIds(document);
  const claims: ResultClaim[] = [];
  for (const raw of document.claims as ObjectValue[]) {
    const evidence: ClaimEvidenceRef[] = [];
    for (const ref of raw.evidence as ObjectValue[]) {
      const digest = ref.digest as string;
      const carrier = recordsById.has(digest)
        ? undefined
        : await bookCarrier(digest);
      const resolved = recordsById.has(digest) || carrier !== undefined;
      evidence.push({ digest, resolved });
      if (resolved) await resolveRecord(digest, carrier);
    }
    const missing = evidence
      .filter((ref) => !ref.resolved)
      .map((ref) => ref.digest);
    const type = Object.hasOwn(raw, "type")
      ? typeof raw.type === "string"
        ? raw.type
        : JSON.stringify(raw.type)
      : REQUIREMENT_CLAIM;
    const presentation = raw.presentation as ObjectValue;
    // A claim of a type this module does not know is judged by the bodies it
    // carries, so a misspelt type does not avoid a body's check. Its row stays
    // unrecognized (spec section 4.1) and it stands when its bodies agree.
    const known = KNOWN_CLAIM_TYPES.has(type);
    const judgeClose =
      type === CLOSE_CLAIM || (!known && Object.hasOwn(raw, "close"));
    const judgeReconcile =
      type === RECONCILE_CLAIM || (!known && Object.hasOwn(raw, "reconcile"));
    const body = judgeClose ? closeBody(raw) : undefined;
    const reconcile = judgeReconcile ? reconcileBody(raw) : undefined;
    let close: ResultClose | undefined;
    if (body !== undefined) {
      const closeRef = body.close_ref.digest as string;
      const asserted = body.close_state;
      const closeRecord = recordsById.get(closeRef);
      const supplied = closeRecord !== undefined;
      const peer = asString(body.peer);
      // The Close's own book and signer: its disclosed header's `book_id`
      // and its local `key_id`. Only a link from another book -- the
      // named peer's -- under another key can make its state.
      const closeHeader =
        closeRecord === undefined
          ? undefined
          : verifiedPayload(context, closeRecord.capsule_id, "agent_input");
      const closeBookId = isObject(closeHeader)
        ? asString(closeHeader.book_id)
        : undefined;
      const closeSigner =
        closeRecord === undefined ? {} : await signerOf(closeRecord);
      const { links, ignored } = counterpartyLinks(
        {
          ...(closeBookId === undefined ? {} : { bookId: closeBookId }),
          ...closeSigner,
        },
        peer,
        inbound.get(closeRef) ?? [],
      );
      // A viewer that cannot check the signers (no Ed25519) cannot read the
      // state from the links either: it shows the producer's assertion as
      // such, never a state that would contradict it for that reason alone.
      const derived =
        supplied && closeSigner.keyNotChecked !== true
          ? deriveCloseState(links)
          : undefined;
      const peerCloseRef = isObject(body.peer_close_ref)
        ? asString(body.peer_close_ref.digest)
        : undefined;
      const period = isObject(body.period)
        ? {
            start: asString(body.period.start) ?? "",
            end: asString(body.period.end) ?? "",
          }
        : undefined;
      const wanted: CloseLinkType | undefined =
        derived === "AGREED"
          ? "acknowledges"
          : derived === "CONTESTED"
            ? "rebuts"
            : undefined;
      close = {
        closeRef,
        ...(closeBookId === undefined ? {} : { bookId: closeBookId }),
        ...closeSigner,
        ...(period === undefined ? {} : { period }),
        asserted,
        ...(derived === undefined ? {} : { derived }),
        state: derived ?? asserted,
        derivation: derived === undefined ? "producer-asserted" : "recomputed",
        stateMismatch: derived !== undefined && derived !== asserted,
        peerRefMismatch:
          wanted !== undefined &&
          !links.some(
            (link) => link.type === wanted && link.recordId === peerCloseRef,
          ),
        ...(peer === undefined ? {} : { peer }),
        ...(peerCloseRef === undefined ? {} : { peerCloseRef }),
        links,
        ignored,
      };
      if (supplied) await resolveRecord(closeRef);
    }
    // Three rules FAIL a close claim (#140 section 4.1; maintainer's
    // second and third passes, 2026-09-28 / 2026-09-29). The claim's
    // stated sufficiency and verdict are then the producer's words only:
    // never drawn as the claim's, never counted under its verdict.
    //   evidence:       close_ref and peer_close_ref must be among the
    //                   claim's own evidence[] digests -- a claim reports
    //                   only on a Close, and cites only a state-making
    //                   record, that it puts in evidence.
    //   close_state:    the asserted state differs from the one the
    //                   counterparty links read (a self-acknowledged, a
    //                   third-book or a same-key acknowledger makes no
    //                   state, so an asserted AGREED over it fails here).
    //   peer_close_ref: the record it names is not the counterparty
    //                   record carrying the link that makes the state.
    // The first rule that fails the claim is the one it reports.
    const failures: { on: ClaimFailure; why: string }[] = [];
    const fail = (on: ClaimFailure, why: string) => failures.push({ on, why });
    if (type === CALIBRATION_CLAIM) {
      const why = calibrationFailure(evidence, cited);
      if (why !== undefined) fail("calibration", why);
    }
    // A body on a claim whose type has no such body (the schema's type to
    // body binding): dropping the `type` must not avoid the body's check.
    if (known) {
      if (type !== RECONCILE_CLAIM && Object.hasOwn(raw, "reconcile")) {
        fail(
          "sufficiency",
          `a ${type} claim carries a reconcile body, which only a reconcile claim has`,
        );
      }
      if (type !== CLOSE_CLAIM && Object.hasOwn(raw, "close")) {
        fail(
          "close_state",
          `a ${type} claim carries a close body, which only a close claim has`,
        );
      }
    }
    // A body this module cannot read cannot be checked, so the claim fails:
    // leaving out one tally must not avoid the check on the tallies.
    if (judgeReconcile && reconcile === undefined) {
      fail(
        "sufficiency",
        "tallies cannot be read: the claim's reconcile body is absent or malformed",
      );
    }
    if (judgeClose && body === undefined) {
      fail(
        "close_state",
        "close_state cannot be read: the claim's close body is absent or malformed",
      );
    }
    if (reconcile !== undefined) {
      const derived = reconcileSufficiency(reconcile.tallies);
      if (raw.sufficiency !== derived) {
        fail(
          "sufficiency",
          `sufficiency mismatch: asserted ${String(raw.sufficiency)}, the claim's tallies give ${derived}`,
        );
      }
    }
    if (close !== undefined) {
      const inEvidence = new Set(evidence.map((ref) => ref.digest));
      const outside = (
        [
          ["close_ref", close.closeRef],
          ["peer_close_ref", close.peerCloseRef],
        ] as const
      ).filter(([, digest]) => digest !== undefined && !inEvidence.has(digest));
      if (outside.length > 0) {
        fail(
          "evidence",
          outside
            .map(
              ([field, digest]) =>
                `${field} ${digest} is not among the claim's evidence[] digests`,
            )
            .join("; "),
        );
      } else if (close.stateMismatch) {
        const why =
          close.ignored.length === 0
            ? ""
            : ` (ignored ${close.ignored.map((link) => `${link.type} from ${link.recordId}: ${link.reason}`).join("; ")})`;
        fail(
          "close_state",
          `close_state mismatch: asserted ${close.asserted}, the cited Close's links read ${close.state}${why}`,
        );
      } else if (close.peerRefMismatch) {
        fail(
          "peer_close_ref",
          `peer_close_ref ${close.peerCloseRef ?? "(absent)"} is not the counterparty record carrying the ${close.state === "AGREED" ? "acknowledges" : "rebuts"} link that makes this Close ${close.state}`,
        );
      }
      if (
        close.asserted !== "UNILATERAL" &&
        (!nonEmptyString(close.peer) || !isHex64(close.peerCloseRef))
      )
        fail(
          "close_state",
          `${close.asserted} needs the named peer and the peer's record (peer, peer_close_ref)`,
        );
      // Spec section 4.1: a contested Close is never met, whichever state the
      // Result asserts.
      if (close.state === "CONTESTED" && raw.verdict === "met")
        fail("close_state", "a CONTESTED close is never met");
    }
    const failed = failures[0];
    claims.push({
      id: raw.id as string,
      type,
      recognized:
        type === REQUIREMENT_CLAIM ||
        type === CALIBRATION_CLAIM ||
        (type === CLOSE_CLAIM && body !== undefined) ||
        (type === RECONCILE_CLAIM && reconcile !== undefined),
      contractRef: raw.contract_ref as string,
      requirementRef: raw.requirement_ref as string,
      tier: raw.tier as Tier,
      grade: raw.grade as Grade,
      sufficiency: raw.sufficiency as Sufficiency,
      verdict: raw.verdict as Verdict,
      outOfScopeAllowed: raw.out_of_scope_allowed === true,
      ...(typeof raw.applies_from === "string"
        ? { appliesFrom: raw.applies_from }
        : {}),
      later: later.has(raw.id as string),
      ...(typeof raw.reason === "string"
        ? {
            reason: raw.reason,
            reasonKind: Object.hasOwn(REASON_KINDS, raw.reason)
              ? REASON_KINDS[raw.reason]
              : ("unregistered" as const),
          }
        : {}),
      ...(isObject(raw.subject_bundle) &&
      typeof raw.subject_bundle.digest === "string"
        ? { subjectBundle: raw.subject_bundle.digest }
        : {}),
      support:
        evidence.length > 0 && missing.length === 0
          ? "supported"
          : "unsupported",
      evidence,
      missing,
      proofs: (raw.proofs as ObjectValue[]).map((proof) => ({
        kind: proof.kind as ProofKind,
        digest: proof.digest as string,
      })),
      presentation: {
        kind: presentation.kind as ClaimPresentation["kind"],
        status: presentation.status as EvidenceStatus,
        ...(typeof presentation.summary === "string"
          ? { summary: presentation.summary }
          : {}),
        ...(typeof presentation.narrative === "string"
          ? { narrative: presentation.narrative }
          : {}),
        ...(Array.isArray(presentation.evidence)
          ? {
              evidence: (presentation.evidence as ObjectValue[]).map(
                (ref) => ref.digest as string,
              ),
            }
          : {}),
      },
      ...(close === undefined || !known ? {} : { close }),
      ...(reconcile === undefined || !known ? {} : { reconcile }),
      failed: failed !== undefined,
      ...(failed === undefined
        ? {}
        : { failure: failed.why, failedOn: failed.on }),
    });
  }

  const aggregate = document.aggregate as ObjectValue;
  const coverage = aggregate.coverage as ObjectValue;
  const buckets = aggregate.buckets as ObjectValue;
  const counts = recomputeCounts(
    document,
    new Set(claims.filter((claim) => claim.failed).map((claim) => claim.id)),
  );
  const rootCoordinates = logCoordinates(memberships, rootRecord.capsule_id);
  return {
    capsuleId: rootRecord.capsule_id,
    member: carried.member,
    form: carried.form,
    generatedAt: document.generated_at as string,
    ...(typeof document.applicability_as_of === "string"
      ? { applicabilityAsOf: document.applicability_as_of }
      : {}),
    coverage: counts.coverage,
    statedCoverage: {
      evaluatedPopulation: coverage.evaluated_population as number,
      excludedNotApplicable: coverage.excluded_not_applicable as number,
      unknownCount: coverage.unknown_count as number,
      ...(nonNegativeInteger(coverage.not_yet_in_force)
        ? { notYetInForce: coverage.not_yet_in_force }
        : {}),
    },
    ...(Array.isArray(coverage.requirements_covered)
      ? {
          requirementsCovered: (
            coverage.requirements_covered as ObjectValue[]
          ).map((entry) => ({
            contractRef: entry.contract_ref as string,
            requirementRef: entry.requirement_ref as string,
          })),
        }
      : {}),
    bucketCounts: counts.bucketCounts,
    countMismatches: counts.mismatches,
    buckets: {
      met: [...(buckets.met as string[])],
      notMet: [...(buckets.not_met as string[])],
      notEvaluable: [...(buckets.not_evaluable as string[])],
      ...(Array.isArray(buckets.out_of_scope)
        ? { outOfScope: [...(buckets.out_of_scope as string[])] }
        : {}),
    },
    claims,
    records: cited,
    ...(rootCoordinates === undefined
      ? {}
      : { logCoordinates: rootCoordinates }),
    ...recordTimes(rootRecord),
  };
}
