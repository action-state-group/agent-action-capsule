import {
  asString,
  isObject,
  zoneStatement,
  type ObjectValue,
  type ZoneStatement,
} from "./evidence-graph.js";
import {
  CALIBRATION_SUMMARY_V1,
  HUMAN_RATING_V1,
  readCalibrationSummary,
  readHumanRating,
  type CalibrationClauseTally,
  type CalibrationSummaryRecord,
  type HumanRatingRecord,
  type KOfN,
} from "./calibration-summary.js";
import { jsonDigest } from "./json.js";
import {
  REQUIREMENT_CLAIM,
  type CitedRecord,
  type ResultClaim,
  type ResultRoot,
  type Tier,
} from "./result-root.js";

/**
 * The outcome-report card: a presentation of a verified Result v0 root,
 * never a source of facts. Every number here is recomputed from
 * `result.claims` and the `evaluation-report/v1` / `calibration-summary/v1`
 * records they cite -- never carried as a producer's word, the same rule
 * `result-root.ts` already holds for the generic Result page -- and every
 * term it prints (pack, version, outcome statement, checks, criterion
 * wording) is read from the sealed claims and reports, or shown as "not
 * stated". Nothing here computes money: the card reports outcomes; pricing
 * over them is a product concern outside this package.
 *
 * Claim identity carries the grouping this card needs and Result v0 does
 * not natively have (a claim is one requirement, not one conversation):
 * `id` is `<conversationId>::<checkId>.<criterionId>`, `requirement_ref` is
 * `<checkId>.<criterionId>`. Both are this card's own convention (the
 * producer writes them; evidencebook-skills' `scripts/result_v0.py` does);
 * nothing about Evidence Result v0 requires it, and a bundle that does not
 * follow it simply yields no conversations (see `groupClaims`).
 *
 * DATA SHAPE: the judge seals one `evaluation-report/v1` capsule per case
 * PER CRITERION. Each of this card's claims cites exactly one such report
 * by digest, and that report record itself is this card's whole source for
 * that claim's rationale, structured reason code (when present), judge pin
 * digest, contract id and criterion wording -- see `reportPayload`.
 */

export interface OutcomeReportCriterionTerm {
  readonly id: string;
  /** The criterion id, made readable (`done_in_full` reads "Done in full"); the id itself is shown beside it where it matters. */
  readonly label: string;
  /** Always `NOT_STATED`: the wording a page prints is the sealed `clause_claim` (see `criterionWordings`), never a table of this card's. */
  readonly text: string;
}
export interface OutcomeReportCheckTerm {
  readonly id: string;
  /** The check id, made readable; no sealed record states a check's question. */
  readonly question: string;
  readonly description: string;
  /** An icon NAME the view draws as inline SVG, never an emoji glyph. */
  readonly icon: string;
  readonly criteria: readonly OutcomeReportCriterionTerm[];
}
export interface OutcomeReportPackTerm {
  /** `<contract_id>` of the one `contract_ref` every requirement claim names, else `NOT_STATED`. */
  readonly id: string;
  /** `<version>` of that `contract_ref`, else `NOT_STATED`. */
  readonly version: string;
  /** The outcome requirement's `statement` of a cited Evidence Contract record for that contract, else `NOT_STATED`. */
  readonly outcomeStatement: string;
  /** When the terms were locked. No Evidence Contract field states it, so this is `NOT_STATED`. */
  readonly locked: string;
  /** Whether the counterparty agreed to these terms. Nothing this card reads shows that (a countersignature over the contract would), so this is `NOT_STATED`. */
  readonly agreement: string;
  /** How this card resolves a conversation: its own roll-up rule, stated so a reader can check it, not a term of any agreement. */
  readonly resolutionRule: string;
}
/**
 * The terms the page prints, all read from the bundle: the claims, the
 * reports they cite and, when cited, the Evidence Contract record. Nothing
 * in this object is hard-coded about any domain; what the bundle does not
 * state reads `NOT_STATED`.
 */
export interface OutcomeReportTerms {
  readonly pack: OutcomeReportPackTerm;
  readonly checks: readonly OutcomeReportCheckTerm[];
  /**
   * Human labels for a structured `reason_code`. No sealed record states
   * them yet, so this is empty and `missedReasonGroups` names the failing
   * criterion instead: an unlabelled code never reaches the page as raw
   * text, and no label is invented for one.
   */
  readonly reasonCodes: Readonly<Record<string, string>>;
}

/** What the page prints for a term no sealed record in the bundle states. */
export const NOT_STATED = "not stated";

/** The roll-up rule this card applies (see `rollUp`), printed verbatim. */
export const RESOLUTION_RULE =
  "A conversation resolves only when every criterion judged for it is met or does not apply, and at least one is met.";

/** `done_in_full` reads "Done in full". */
export function readableId(id: string): string {
  const words = id.replaceAll("_", " ").replaceAll("-", " ").trim();
  return words.length === 0 ? id : words[0]!.toUpperCase() + words.slice(1);
}

const CLAIM_ID_SEPARATOR = "::";

export type ConversationVerdict = "met" | "not_met" | "not_evaluable";

export interface ConversationCriterion {
  readonly checkId: string;
  readonly criterionId: string;
  /**
   * Absent only for `verdict: "not_applicable"` or `"no_claim"`: Evidence Result v0's Verdict
   * enum has no not_applicable value (evidencebook-skills' result_v0.py
   * excludes such a criterion from `claims[]` entirely -- see
   * `aggregate.coverage.excluded_not_applicable` -- never emits a claim with
   * that verdict), so there is no claim object to carry for it here either.
   * Every other verdict always has one, `out_of_scope` included (Result v0
   * section 4.2: a judged claim, counted on its own, never as not
   * applicable).
   */
  readonly claim?: ResultClaim;
  /**
   * The claim's own drawn verdict: `failed`/`unsupported` never read as `met`
   * (see `drawnVerdict`). `not_applicable` and `no_claim` carry no claim (see
   * `claim` above) -- a reader is still shown WHICH criterion, just not its
   * rationale/tier/evidence, none of which the Result v0 document carries for
   * a criterion it has no claim for. `no_claim` is a gap: a missing claim
   * the Result's exclusions do not account for (see `groupClaims`), never
   * passing and never not applicable.
   */
  readonly verdict:
    | ConversationVerdict
    | "failed"
    | "unsupported"
    | "not_applicable"
    | "no_claim"
    | "out_of_scope";
  readonly rationale?: string;
  /** Present only when the cited evaluation-report/v1 record carries one; never inferred from rationale text. */
  readonly reasonCode?: string;
  /**
   * The judge's per-verdict probabilities and confidence, read back out of the
   * sealed `rationale` text (`probabilities={...}, confidence=...`), which is
   * where the judge pipeline wrote them: the report carries no structured
   * probability field. Absent when the sealed text does not carry that form --
   * never estimated.
   */
  readonly probabilities?: Readonly<Record<string, number>>;
  readonly confidence?: number;
  /** The cited report: the id the claim cites (the report capsule) and, for a book-form record, the book record carrying it. */
  readonly reportCapsuleId?: string;
  readonly reportRecordId?: string;
  /** The case record the report says it judged (`source_capsule_id`), as the sealed report states it. */
  readonly sourceCapsuleId?: string;
  /** The judge pin digest the cited report states, when it is disclosed: a judge ran on this criterion. */
  readonly judgePinDigest?: string;
  /**
   * What the bundle shows of the cited report (see `ReportState`); present
   * whenever `claim` is. Whether a judge ran on this criterion is then
   * known only for a disclosed report (yes when it states a judge pin, no
   * when it does not); for a withheld, mismatched or unreadable report it
   * is unknown, and a view says so rather than guess.
   */
  readonly reportState?: ReportState;
  /**
   * The criterion's wording exactly as the cited report sealed it
   * (`evaluation-report/v1.clause_claim`: the text the judge was given), read
   * only when the report's own `clause_id` names this criterion.
   */
  readonly clauseClaim?: string;
}

/**
 * Where the wording a reader is shown for one criterion comes from.
 *
 * - `sealed`: every cited report of this criterion that states a
 *   `clause_claim` states this same text -- the wording the judge was given,
 *   sealed in the evidence;
 * - `unstated`: no cited report states one (an older pipeline, or a
 *   criterion judged not_applicable everywhere, which Result v0 never
 *   cites); the page says "not stated";
 * - `mixed`: cited reports state different wordings; none is picked and the
 *   disagreement is labelled.
 */
export interface CriterionWording {
  readonly text: string;
  readonly source: "sealed" | "unstated" | "mixed";
}

/**
 * The judge's probabilities, parsed from the sealed rationale text only. The
 * pattern is the one evidencebook-skills' Jev judge writes
 * ("probabilities={'met': 0.89, ...}, confidence=0.86"); anything else yields
 * nothing.
 */
export function parseJudgeProbabilities(rationale: string | undefined): {
  probabilities?: Record<string, number>;
  confidence?: number;
} {
  if (rationale === undefined) return {};
  const out: { probabilities?: Record<string, number>; confidence?: number } =
    {};
  const block = /probabilities=\{([^}]*)\}/u.exec(rationale);
  if (block !== null) {
    // Every entry must be a whole `'name': <number>` pair whose number is a
    // whole token (sign, fraction, signed exponent, then a delimiter) in
    // [0, 1]. One entry that is not -- `'met': 1e+2`, `1.2e2`, text -- makes
    // the whole set unreadable: a partial set would misstate the judge.
    const probabilities: Record<string, number> = {};
    let readable = true;
    const entries = block[1]!.split(",").map((e) => e.trim());
    for (const entry of entries) {
      if (entry === "" && entries.length === 1) {
        readable = false;
        break;
      }
      const match = new RegExp(`^'([a-z_]+)':\\s*(${NUMBER_TOKEN})$`, "u").exec(
        entry,
      );
      const value = match === null ? Number.NaN : Number(match[2]);
      if (match === null || !isProbability(value)) {
        readable = false;
        break;
      }
      probabilities[match[1]!] = value;
    }
    if (readable && Object.keys(probabilities).length > 0)
      out.probabilities = probabilities;
  }
  const confidence = new RegExp(
    `confidence=(${NUMBER_TOKEN})(?=[\\s,.;)]*$|[\\s,;)])`,
    "u",
  ).exec(rationale);
  if (confidence !== null) {
    const value = Number(confidence[1]);
    if (isProbability(value)) out.confidence = value;
  }
  return out;
}

/** One whole JSON-style number: optional sign, digits, fraction, signed exponent. */
const NUMBER_TOKEN =
  "[+-]?(?:[0-9]+(?:\\.[0-9]+)?|\\.[0-9]+)(?:[eE][+-]?[0-9]+)?";

function isProbability(value: number): boolean {
  return Number.isFinite(value) && value >= 0 && value <= 1;
}

export interface TranscriptToolCall {
  readonly name: string;
  /** The call's arguments as sealed, rendered as JSON text. */
  readonly arguments: string;
}
export interface TranscriptTurn {
  readonly role: string;
  readonly content?: string;
  readonly toolCalls: readonly TranscriptToolCall[];
}
/**
 * What the agent did, as the bundle carries it. `verified` only when a cited
 * record (a book record's carried capsule, or a plain capsule) discloses a
 * transcript whose agent_input commitment equals the commitment of the case
 * capsule the judge's reports name (`source_capsule_id`), and whose sealed
 * case identity is this conversation; `mismatch` when a transcript is cited but one of those links
 * fails (it is then not drawn); `absent` when none is cited.
 *
 * `cited` is the weaker statement for a case read from the claims because
 * every report is withheld (`Conversation.caseFrom` "claims"): the
 * transcript is the case the claims cite -- the case record's own disclosed
 * input, or a different cited record committing to the same input -- but no
 * report in the bundle names the case the judge read, so this is never
 * "the conversation the judge read". It is never `verified`.
 */
export interface ConversationTranscript {
  readonly state: "verified" | "cited" | "mismatch" | "absent";
  readonly turns?: readonly TranscriptTurn[];
  readonly transcriptRecordId?: string;
  readonly caseRecordId?: string;
  readonly inputDigest?: string;
  readonly reason?: string;
}

/**
 * Which date a conversation is counted under: the record's own date when
 * the bundle carries one verifiably, labelled as such, so a relying party
 * knows a capsule sealed today may report on an earlier day.
 *
 * - `source`: the judged case record is backfilled (`provenance_mode.mode`
 *   "backfilled", AAC -05 "Provenance mode and backfilled records"): the
 *   source's own `source_asserted_at`, as given -- "source says",
 *   self-attested, never witnessed by being carried;
 * - `record`: the judged case record states no backfill: its own
 *   `timestamp`, as given -- when its producer says the action occurred;
 * - `judged`: no case record the reports name is cited and checks out, or
 *   it states no usable time: the day the judge's reports were sealed under
 *   (`period`), the card's behaviour before record dating.
 *
 * The day is the first ten characters of the stated time exactly as written
 * (`YYYY-MM-DD`): no zone is assigned and nothing is converted. `stated` is
 * the full value verbatim; `zone` marks a time that states no zone.
 */
export interface ConversationDate {
  readonly basis: "source" | "record" | "judged";
  readonly date: string;
  readonly stated?: string;
  readonly zone?: ZoneStatement;
  /** `provenance_mode.imported_at`, as given, when the record is backfilled. */
  readonly importedAt?: string;
}

export interface Conversation {
  readonly conversationId: string;
  readonly transcript: ConversationTranscript;
  /** The case record every cited report of this conversation names (`source_capsule_id`), only when they all agree; when every report is withheld, the one case capsule every claim cites (`caseFrom: "claims"`). */
  readonly sourceCapsuleId?: string;
  /** Where `sourceCapsuleId` was read: the disclosed reports, or the claims' own citations when the reports are withheld. */
  readonly caseFrom?: "reports" | "claims";
  /** The date this conversation is counted under (`dated.date`), see `ConversationDate`. */
  readonly day: string;
  readonly dated: ConversationDate;
  /** The day its judge's reports were sealed under (`period`), whatever `dated` says. */
  readonly judgedDay: string;
  readonly criteria: readonly ConversationCriterion[];
  /**
   * Criteria whose claim is not yet in force (Result v0 section 4.3,
   * contract-report-v1 section 2): readiness only, outside every tally, count
   * and roll-up. Drawn in their own section, never merged with `criteria`; a
   * later `not_met` is never a violation. A later claim that failed
   * verification is not here: it stays in `criteria`, drawn failed.
   */
  readonly notYetInForce: readonly ConversationCriterion[];
  readonly checkVerdicts: ReadonlyMap<string, ConversationVerdict>;
  /** AND over every check, recomputed here (see `rollUp`) -- never asserted by any record. */
  readonly verdict: ConversationVerdict;
}

export interface OutcomeReportDay {
  readonly date: string;
  readonly policyChanged: string | null;
  readonly conversations: readonly Conversation[];
  readonly resolvedCount: number;
  /** The days this day's conversations were judged and sealed under, sorted. */
  readonly judgedDays: readonly string[];
}

/** How the calendar and period are dated across the whole bundle. */
export interface OutcomeReportDating {
  /** `mixed` when conversations are dated on different bases. */
  readonly basis: ConversationDate["basis"] | "mixed";
  readonly counts: Readonly<Record<ConversationDate["basis"], number>>;
  /** Every day a cited report was sealed under, sorted. */
  readonly judgedDays: readonly string[];
  /** Conversations whose stated time carries no zone. */
  readonly zoneNotStated: number;
}

/**
 * The judge pin's components as the cited reports carry them
 * (`evaluation-report/v1.judge_pin`: exactly what `capsulectl judge pin` was
 * given). Shown only beside a digest they were checked against: see
 * `verifyJudgePin`.
 */
export interface JudgePinComponents {
  readonly modelId: string;
  readonly modelVersion?: string;
  readonly promptDigest: string;
  readonly axesDigest: string;
  readonly samplingParams?: ObjectValue;
}

export interface OutcomeReportRunInfo {
  /**
   * The `<contract_id>@<version>` every requirement claim of the Result names
   * (`claims[].contract_ref`, the headline document's own word, schema-checked
   * by `result build`), when every one agrees. Only when no claim names one is
   * it read from the cited reports instead (`contract_ref`, else `contract`).
   */
  readonly contract?: string;
  /** `capsulectl judge pin`'s combined digest over model id + judge prompt + axes + sampling params -- the one judge-identity value the real pipeline actually seals (never split back into model id / prompt digest / axes digest unless the reports carry the components, see `judgePin`). */
  readonly judgePinDigest?: string;
  /** The pin's components, when every judged report carries the same ones. */
  readonly judgePin?: JudgePinComponents;
  /**
   * Whether `judgePin` recomputes to `judgePinDigest` (JSON-DIGEST over
   * model_id, model_version, sampling_params, prompt_digest, axes_digest --
   * capsule-cli's `judgePinDigest`). Undefined until `verifyJudgePin` has run,
   * or when there are no components to check. A view draws the components
   * only when this is true.
   */
  readonly judgePinRecomputes?: boolean;
  /** False when the cited reports disagree on contract or judge pin; `contract`/`judgePinDigest` are then omitted entirely, never drawn from an arbitrary one of the disagreeing values. */
  readonly pinned: boolean;
  /** Claims whose cited report the bundle carries but does not disclose (`reportState` withheld), of `reportsCited`: the judge pin and rationale live in those reports, so a view says "withheld", never "not stated". */
  readonly reportsWithheld?: number;
  /** Claims whose cited report is supplied but does not match its commitment (`reportState` mismatch): never read, and never counted as withheld. */
  readonly reportsMismatched?: number;
  /** Claims whose cited report is disclosed but is not an object (`reportState` unreadable): never counted as withheld. */
  readonly reportsUnreadable?: number;
  /** Claims whose cited report capsule is missing or does not check out (`reportState` invalid): never counted as withheld. */
  readonly reportsInvalid?: number;
  /** Claims whose cited report is supplied under a commitment mark this reader does not know (`reportState` unchecked): not read, not a pass. */
  readonly reportsUnchecked?: number;
  /** Claims citing a report the bundle carries; present whenever any of the five counts above is. */
  readonly reportsCited?: number;
}

/**
 * The reader conventions below are this reader's, pending
 * action-state-group/evidencebook-skills#73 and #74. Neither the schemas nor
 * the company copy of judge-record-family-v1.md state them:
 *
 * - Binding: a rating is bound to the requirement claim that cites its rated
 *   case digest in `evidence[]` (the producer seals one
 *   `evaluation-report/v1` per case per criterion, and a claim cites that
 *   report). `human-rating/v1` itself names no clause.
 * - Clause: a summary clause's `clause_ref` is read as that claim's
 *   `requirement_ref`. Section 8 does not say what `clause_ref` cites.
 * - Counting (pending evidencebook-skills#74; settled with Sherlock2 for
 *   this reader): a rating counts, in both k and n, only when its `label`
 *   AND its bound claim's verdict are each `met` or `not_met`; it agrees
 *   when the two are equal. `not_evaluable` (the live form of the sampling
 *   spec's `unsure`, which that spec drops from numerator and denominator),
 *   `out_of_scope` and any other label or verdict, on either side, leave
 *   the rating out. The schema leaves `label` open.
 * - Population: the cited ratings are read as a sample of the cases behind
 *   a clause's counts, not the whole population. Section 8 does not say they
 *   are all of them, so fewer ratings than the stated n is never a mismatch.
 */

/**
 * A `human-rating/v1` record the calibration claim cites, with the judge's
 * verdict on the same case when the Result settles it (see the binding
 * convention above): `judged` is present only when every requirement claim
 * citing the rated case that has not failed verification names the same
 * requirement and verdict, and at least one does.
 */
export interface CalibrationRating {
  /** The digest the calibration claim cites the rating by. */
  readonly digest: string;
  readonly rating: HumanRatingRecord;
  readonly judged?: {
    readonly claimId: string;
    readonly requirementRef: string;
    readonly verdict: string;
  };
  /** The rating's `label` equals the judge's verdict; present only with `judged` when the label and the judge's verdict are both `met` or `not_met` (the counting convention above). */
  readonly agrees?: boolean;
}

/**
 * How a clause's stated agreement compares with the count recomputed from
 * the cited ratings, under the conventions above. Since the cited ratings
 * are read as a sample, not the population:
 *
 * - `mismatch`: the recomputed count contradicts the stated one, because it
 *   has more agreeing ratings than the stated k or more disagreeing ones than
 *   the stated n - k (so recomputed n above the stated n, or the same n with
 *   a different k). It is a finding: the stated count is kept as the record
 *   states it and never replaced by the recomputed one.
 * - `matches`: the recomputed count equals the stated one.
 * - `not_recomputable`: anything else. That covers fewer bound ratings than
 *   the stated n without a contradiction, no rating bound to the clause
 *   (including a claim that cites no rating), and a cited rating that does
 *   not match its schema or is bound to no judged requirement claim, since
 *   that rating could belong to any clause.
 */
export type CalibrationAgreementCheck =
  | "matches"
  | "mismatch"
  | "not_recomputable";

export interface CalibrationClause extends CalibrationClauseTally {
  /** The bound ratings whose label and judge verdict both count and whose requirement_ref is this clause_ref (the clause and counting conventions above): n of them, k agreeing. Present whenever at least one such rating exists and every cited rating is bound; even then it is not a replacement for the stated count. */
  readonly recomputedAgreement?: KOfN;
  readonly agreementCheck: CalibrationAgreementCheck;
}

/**
 * One `calibration` claim and the `calibration-summary/v1` record it cites
 * (schemas/judge/calibration-summary-v1.json), with the `human-rating/v1`
 * records it cites for the drill-down. Citations are read once per digest,
 * so a record cited twice counts once. `state` is `read` when the claim
 * cites exactly one disclosed record naming `calibration-summary/v1` and it
 * matches the schema (including `k <= n`); `not_matching` when that record
 * does not match, so nothing of it is read; `ambiguous` when the claim cites
 * more than one. `clauses` is empty unless `state` is `read`. No rate or
 * percentage is computed or stored: every figure is `k` of `n`.
 */
export interface CalibrationReading {
  readonly claim: ResultClaim;
  readonly state: "read" | "not_matching" | "ambiguous";
  /** Digest of the cited summary record; the first one cited when `ambiguous`. */
  readonly summaryDigest: string;
  readonly summary?: CalibrationSummaryRecord;
  readonly clauses: readonly CalibrationClause[];
  /** Cited ratings that match their schema, in citation order. */
  readonly ratings: readonly CalibrationRating[];
  /** Cited records naming `human-rating/v1` that do not match its schema; never read. */
  readonly ratingsNotMatching: number;
  /** Cited ratings bound to a judged claim whose requirement_ref names no clause of the summary, so no clause counts them. Zero unless `state` is `read`. */
  readonly ratingsOutsideClauses: number;
}

export interface MissedReasonGroup {
  readonly key: string;
  readonly label: string;
  /** True when every claim in the group carried a structured reason_code WITH a human label in `terms.reasonCodes`; false when this is a criterion-only fallback group. */
  readonly structured: boolean;
  readonly conversations: readonly Conversation[];
}

/**
 * A host's source day for each case, keyed by the id of the case record a
 * conversation's claims cite; each value a UTC `YYYY-MM-DD` (see
 * `OutcomeReportOptions.caseDays` and {@link hostCaseDay}).
 */
export type CaseDays = Readonly<Record<string, string>>;

export interface OutcomeReportOptions {
  readonly percentages: boolean;
  /**
   * Host-supplied source day of a case, keyed by the id of the case record
   * (for a case-set Result, the `case_bundle` record) that a conversation's
   * claims cite as evidence; the value is a UTC `YYYY-MM-DD`. A conversation
   * whose claims cite exactly one distinct day through this map is dated by
   * it (`dated.basis` "source", `day`), the way a bundle that carries the
   * case record is. `judgedDay` is never changed: it stays the day the
   * reports say. An entry that is not a real `YYYY-MM-DD` day is ignored, as
   * is a conversation with no entry or with entries that disagree; both keep
   * the dating they would have without this option. Only own keys count.
   */
  readonly caseDays?: CaseDays;
  /** Producer's plain-text note, labelled not evidence -- see `OutcomeReportPresentation`. */
  readonly producerNote?: {
    readonly title: string;
    readonly lines: readonly string[];
  };
  /** Criteria the producer marks as edited, with badge text -- see `OutcomeReportPresentation`. */
  readonly editedCriteria?: readonly {
    readonly criterion: string;
    readonly badge: string;
  }[];
}

/** A criterion's tier as observed across every claim citing it: `Tier` when every claim citing this criterion agrees, `"unknown"` when no claim cites it at all, `"mixed"` when cited claims disagree -- the tier a reader is shown is never picked arbitrarily when the records themselves don't settle it. */
export type CriterionTierReading = Tier | "unknown" | "mixed";

export interface OutcomeReportModel {
  readonly terms: OutcomeReportTerms;
  readonly options: OutcomeReportOptions;
  readonly days: readonly OutcomeReportDay[];
  readonly dating: OutcomeReportDating;
  readonly conversations: readonly Conversation[];
  /**
   * Conversations whose every claim is not yet in force: in no day, count or
   * roll-up (never "could not decide"), drawn only in the not-yet-in-force
   * section. A conversation with both in-force and later claims stays in
   * `conversations`, its later criteria in `Conversation.notYetInForce`. An
   * all-later conversation has no in-force criterion: its `verdict` and
   * `checkVerdicts` are the empty roll-up (`not_evaluable`) only as a
   * placeholder, never a judgment a reader is shown.
   */
  readonly notYetInForce: readonly Conversation[];
  readonly runInfo: OutcomeReportRunInfo;
  readonly calibration: readonly CalibrationReading[];
  readonly checkPassCounts: ReadonlyMap<string, number>;
  readonly missedReasons: readonly MissedReasonGroup[];
  /** requirementRef (`<checkId>.<criterionId>`) -> tier, read from the claims that cite it -- never from `terms`. See `CriterionTierReading`. */
  readonly criterionTiers: ReadonlyMap<string, CriterionTierReading>;
  /** requirementRef -> the wording to print, from the sealed reports when they state it. See `CriterionWording`. */
  readonly criterionWording: ReadonlyMap<string, CriterionWording>;
  readonly resolvedCount: number;
  readonly missedCount: number;
  readonly totalCount: number;
  readonly heldCount: number;
  readonly addedCount: number;
  /** Criterion judgments read as not_applicable (see `ConversationCriterion.verdict`) across every conversation -- never folded into `missedCount`, consistent with the roll-up's own rule that not_applicable counts as passing. */
  readonly notApplicableCount: number;
  /** Criterion judgments read as out_of_scope (Result v0 section 4.2), counted apart from not_applicable. */
  readonly outOfScopeCount: number;
  /** Criteria with no claim that the Result's exclusions do not account for (see `ConversationCriterion.verdict`): gaps, each also counted where it rolls up, as not_evaluable. */
  readonly noClaimCount: number;
  /**
   * Requirements of the cited Evidence Contract the run did not cover (Result
   * v0 section 3, `requirements_covered`), as `<checkId>.<criterionId>`
   * refs: not run. They are in no conversation, no count and no roll-up.
   * Empty when the Result does not list what it covered, or when the bundle
   * cites no contract record to name the others.
   */
  readonly notRun: readonly string[];
  readonly capsuleId: string;
}

/** `<checkId>.<criterionId>` split at its first dot; undefined without one. */
function criterionRef(
  requirementRef: string,
): { checkId: string; criterionId: string } | undefined {
  const dot = requirementRef.indexOf(".");
  if (dot === -1) return undefined;
  return {
    checkId: requirementRef.slice(0, dot),
    criterionId: requirementRef.slice(dot + 1),
  };
}

function parseClaimGrouping(
  claim: ResultClaim,
):
  | { conversationId: string; checkId: string; criterionId: string }
  | undefined {
  const sep = claim.id.indexOf(CLAIM_ID_SEPARATOR);
  if (sep === -1) return undefined;
  const split = criterionRef(claim.requirementRef);
  if (split === undefined) return undefined;
  return { conversationId: claim.id.slice(0, sep), ...split };
}

/** The claim's verdict as a reader may draw it: never `met` for a failed or unsupported claim. */
function drawnVerdict(claim: ResultClaim): ConversationCriterion["verdict"] {
  if (claim.failed) return "failed";
  if (claim.support === "unsupported") return "unsupported";
  return claim.verdict;
}

/**
 * The claim's one cited `evaluation-report/v1` record, disclosed and
 * resolved against this bundle -- this card's whole source for that
 * criterion's rationale, reason code, judge pin and contract id. Unlike
 * v1, there is no day-level wrapper to unwrap: the cited record IS the
 * per-criterion judgment.
 */
function reportPayload(
  records: ReadonlyMap<string, CitedRecord>,
  claim: ResultClaim,
): ObjectValue | undefined {
  const digest = claim.evidence[0]?.digest;
  return digest === undefined ? undefined : citedPayload(records, digest);
}

/** The disclosed payload of the record cited by `digest`, or undefined. */
function citedPayload(
  records: ReadonlyMap<string, CitedRecord>,
  digest: string,
): ObjectValue | undefined {
  const record = records.get(digest);
  if (record === undefined) return undefined;
  // An evidence-book record's own agent_input is the book's header, not the
  // report: the report is the agent_input of the capsule that record carries,
  // resolved (and digest-checked link by link) by result-root.ts's
  // resolveCarriedInput. A book-form record whose carried input is withheld
  // yields nothing -- the header is never mistaken for the report.
  const input = record.carriedInput ?? record.agentInput;
  if (input.state !== "disclosed") return undefined;
  return isObject(input.payload) ? input.payload : undefined;
}

function dayOf(payload: ObjectValue | undefined): string {
  const period = asString(payload?.period);
  if (period === undefined) return "unknown";
  const colon = period.indexOf(":");
  return colon === -1 ? period : period.slice(colon + 1);
}

const STATED_DAY = /^(\d{4}-\d{2}-\d{2})/u;

/**
 * The day a claim's report was sealed. The report's own `period` when the
 * report is disclosed; otherwise, only when the report is withheld
 * (`reportState` "withheld"), the `timestamp` its capsule states, read only
 * when the bundle carries that capsule and it checks out (`stated`, see
 * result-root.ts). A bundle that withholds the reports (no transcripts
 * attached) still carries the report capsules, so its period is no longer
 * "unknown". A disclosed report without a `period`, and a mismatched,
 * unreadable or invalid report, get no fallback: undefined, as before.
 */
export function reportSealedDay(
  records: ReadonlyMap<string, CitedRecord>,
  claim: ResultClaim,
): string | undefined {
  const period = asString(reportPayload(records, claim)?.period);
  if (period !== undefined) {
    const colon = period.indexOf(":");
    return colon === -1 ? period : period.slice(colon + 1);
  }
  if (reportState(records, claim) !== "withheld") return undefined;
  const digest = claim.evidence[0]?.digest;
  const timestamp =
    digest === undefined ? undefined : records.get(digest)?.stated?.timestamp;
  return timestamp === undefined ? undefined : STATED_DAY.exec(timestamp)?.[1];
}

/**
 * What this bundle lets a reader see of one claim's cited report:
 *
 * - `disclosed`: the report is disclosed, checks against its commitment and
 *   is a JSON object;
 * - `withheld`: the bundle carries the report capsule but not its original
 *   (a bundle built without transcripts);
 * - `mismatch`: an original is supplied but does not match the commitment
 *   (`disclosure_mismatch`), so it is not read;
 * - `unreadable`: disclosed, but not an object a report could be;
 * - `invalid`: the claim cites an evidence-book record whose report capsule
 *   is missing or does not check out (the header commits to no payloads,
 *   the capsule bytes are absent or fail their digest, or the capsule
 *   commits to no hex agent_input digest): nothing was withheld, the
 *   report is broken;
 * - `unchecked`: a report supplied under a commitment mark this reader does
 *   not know: not read, and not a pass;
 * - `not_carried`: the claim cites no report the bundle carries.
 *
 * Only `withheld` means "the reports are withheld": a mismatched,
 * unreadable or invalid report is a different statement, and a view says
 * so. Only `withheld` reports let the claims name the case
 * (`claimsCitedCase`) or date the judging (`reportSealedDay`).
 */
export type ReportState =
  | "disclosed"
  | "withheld"
  | "mismatch"
  | "unreadable"
  | "invalid"
  | "unchecked"
  | "not_carried";

export function reportState(
  records: ReadonlyMap<string, CitedRecord>,
  claim: ResultClaim,
): ReportState {
  const digest = claim.evidence[0]?.digest;
  const record = digest === undefined ? undefined : records.get(digest);
  if (record === undefined) return "not_carried";
  const input = record.carriedInput ?? record.agentInput;
  switch (input.state) {
    case "disclosed":
      return isObject(input.payload) ? "disclosed" : "unreadable";
    case "withheld":
      // A book record's carried report resolves "withheld" also when its
      // capsule is missing or fails its checks (resolveCarriedInput). Only
      // a checked carried capsule (carriedCapsuleId) is truly withheld.
      return record.carriedInput !== undefined &&
        record.carriedCapsuleId === undefined
        ? "invalid"
        : "withheld";
    case "disclosure_mismatch":
      return "mismatch";
    case "disclosure_unchecked":
      return "unchecked";
    default:
      return "unreadable";
  }
}

/**
 * Whether `record` is this conversation's case record: an evidence-book
 * record whose carried capsule checks out (`carriedCapsuleId`) and declares
 * itself this conversation's case (`carriedActionId`). A shared transcript,
 * policy, rubric or judge-pin capsule declares something else and is never
 * one.
 *
 * The declaration is read from data the bundle states, never from the shape
 * of the conversation id: the action id is `urn:<conversation id>`, or, when
 * the case's own disclosed input states its case fields (`sealedCaseIds`)
 * and names this conversation, `urn:` plus any id those fields produce (a
 * model-named conversation id is declared under the model-less id the
 * backfill seals).
 */
function isCaseRecordFor(
  record: CitedRecord | undefined,
  conversationId: string,
): record is CitedRecord & { carriedCapsuleId: string } {
  if (
    record?.carriedCapsuleId === undefined ||
    record.carriedActionId === undefined
  )
    return false;
  if (record.carriedActionId === `urn:${conversationId}`) return true;
  const input = record.carriedInput;
  if (
    input === undefined ||
    input.state !== "disclosed" ||
    !isObject(input.payload)
  )
    return false;
  const ids = sealedCaseIds(input.payload);
  return (
    ids.includes(conversationId) &&
    ids.some((id) => record.carriedActionId === `urn:${id}`)
  );
}

/**
 * The case capsule the claims of one conversation cite beside their reports
 * (`evidence[1..]`), read only when EVERY claim's report is withheld (see
 * `reportState`): the Result's own signed claims then say which case they
 * were judged on. It is a case only when all of these hold:
 *
 * - the record is a case record for this conversation (`isCaseRecordFor`:
 *   a checked carried capsule whose own `action_id` declares this case);
 * - each claim cites exactly one such record, and every claim the same one;
 * - no claim of any other conversation (of `allClaims`, by its
 *   conversation id) cites it.
 *
 * Otherwise there is no case (undefined), and a view says "not stated",
 * never a guess. A conversation whose reports are disclosed but name no case
 * (an older pipeline without `source_capsule_id`), or whose reports are
 * mismatched, unreadable or invalid, gets nothing here either. A case read
 * here is the one the claims cite, not one a report names: which
 * conversation the judge read is not shown (`findTranscript` "cited").
 */
export function claimsCitedCase(
  records: ReadonlyMap<string, CitedRecord>,
  conversationId: string,
  claims: readonly ResultClaim[],
  allClaims: readonly ResultClaim[] = claims,
): string | undefined {
  if (
    claims.length === 0 ||
    !claims.every((claim) => reportState(records, claim) === "withheld")
  )
    return undefined;
  let found: string | undefined;
  for (const claim of claims) {
    const cases = new Set<string>();
    for (const ref of claim.evidence.slice(1)) {
      const record = records.get(ref.digest);
      if (isCaseRecordFor(record, conversationId))
        cases.add(record.carriedCapsuleId);
    }
    if (cases.size !== 1) return undefined;
    const only = [...cases][0]!;
    if (found !== undefined && found !== only) return undefined;
    found = only;
  }
  if (found === undefined) return undefined;
  for (const claim of allClaims) {
    const sep = claim.id.indexOf(CLAIM_ID_SEPARATOR);
    if (sep === -1 || claim.id.slice(0, sep) === conversationId) continue;
    for (const ref of claim.evidence)
      if (
        ref.digest === found ||
        records.get(ref.digest)?.carriedCapsuleId === found
      )
        return undefined;
  }
  return found;
}

/**
 * Of these claims' cited reports (`total`: the claims citing a report the
 * bundle carries): how many are withheld, and how many the bundle supplies
 * but cannot be read (`mismatched`: the original does not match its
 * commitment; `unreadable`: disclosed but not an object; `invalid`: the
 * report capsule is missing or does not check out). Only `withheld` counts
 * as withheld. See `reportState`.
 */
export function withheldReports(
  records: ReadonlyMap<string, CitedRecord>,
  claims: readonly ResultClaim[],
): {
  withheld: number;
  mismatched: number;
  unreadable: number;
  invalid: number;
  unchecked: number;
  total: number;
} {
  let withheld = 0;
  let mismatched = 0;
  let unreadable = 0;
  let invalid = 0;
  let unchecked = 0;
  let total = 0;
  for (const claim of claims) {
    const state = reportState(records, claim);
    if (state === "not_carried") continue;
    total += 1;
    if (state === "withheld") withheld += 1;
    else if (state === "mismatch") mismatched += 1;
    else if (state === "unreadable") unreadable += 1;
    else if (state === "invalid") invalid += 1;
    else if (state === "unchecked") unchecked += 1;
  }
  return { withheld, mismatched, unreadable, invalid, unchecked, total };
}

/**
 * The case record the reports name, when this bundle cites it and its
 * capsule checks out: a book record carrying it (`carriedCapsuleId`) or the
 * plain record itself. Only its `stated` times are read.
 */
export function caseRecord(
  result: ResultRoot,
  claims: readonly ResultClaim[],
  sourceCapsuleId: string | undefined,
): CitedRecord | undefined {
  if (sourceCapsuleId === undefined) return undefined;
  for (const claim of claims)
    for (const ref of claim.evidence) {
      const record = result.records.get(ref.digest);
      if (record === undefined || record.stated === undefined) continue;
      if (
        record.carriedCapsuleId === sourceCapsuleId ||
        (record.carriedCapsuleId === undefined &&
          record.bookRecordId === undefined &&
          record.capsuleId === sourceCapsuleId)
      )
        return record;
    }
  return undefined;
}

const CASE_DAY = /^(\d{4})-(\d{2})-(\d{2})$/u;

/** True for a real calendar day written `YYYY-MM-DD` (proleptic Gregorian, years 0000 to 9999). */
function isCalendarDay(day: string): boolean {
  const m = CASE_DAY.exec(day);
  if (m === null) return false;
  const [year, month, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
  if (month < 1 || month > 12 || d < 1) return false;
  const leap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
  const last =
    month === 2 ? (leap ? 29 : 28) : [4, 6, 9, 11].includes(month) ? 30 : 31;
  return d <= last;
}

/**
 * The day `options.caseDays` gives this conversation: the one distinct valid
 * day among the entries its claims' evidence cites, or undefined (no entry,
 * only invalid entries, or entries that name different days). Any cited
 * record's id counts, and only own keys; a day is a real calendar day from
 * 0000-01-01 to 9999-12-31.
 */
export function hostCaseDay(
  caseDays: CaseDays | undefined,
  claims: readonly ResultClaim[],
): string | undefined {
  if (caseDays === undefined) return undefined;
  const days = new Set<string>();
  for (const claim of claims)
    for (const ref of claim.evidence) {
      if (!Object.prototype.hasOwnProperty.call(caseDays, ref.digest)) continue;
      const day = caseDays[ref.digest];
      if (typeof day === "string" && isCalendarDay(day)) days.add(day);
    }
  return days.size === 1 ? [...days][0] : undefined;
}

/**
 * How the outcome card dates one conversation from its case record (see
 * `ConversationDate`): a backfilled record by its source's own time
 * (`source`), any other by its own timestamp (`record`), else the judged day.
 */
export function conversationDate(
  record: CitedRecord | undefined,
  judgedDay: string,
): ConversationDate {
  const judged: ConversationDate = { basis: "judged", date: judgedDay };
  const stated = record?.stated;
  if (stated === undefined) return judged;
  const mode = stated.provenanceMode;
  if (asString(mode?.mode) === "backfilled") {
    const source = asString(mode?.source_asserted_at);
    const day = source === undefined ? undefined : STATED_DAY.exec(source)?.[1];
    if (source === undefined || day === undefined) return judged;
    const importedAt = asString(mode?.imported_at);
    return {
      basis: "source",
      date: day,
      stated: source,
      zone: zoneStatement(source),
      ...(importedAt === undefined ? {} : { importedAt }),
    };
  }
  const timestamp = stated.timestamp;
  const day =
    timestamp === undefined ? undefined : STATED_DAY.exec(timestamp)?.[1];
  if (timestamp === undefined || day === undefined) return judged;
  return {
    basis: "record",
    date: day,
    stated: timestamp,
    zone: zoneStatement(timestamp),
  };
}

function checksById(
  terms: OutcomeReportTerms,
): ReadonlyMap<string, OutcomeReportCheckTerm> {
  return new Map(terms.checks.map((check) => [check.id, check]));
}

/** AND over a set of drawn per-criterion verdicts: met only when every one is met (never on a failed/unsupported claim); not_met when any is; otherwise not_evaluable. */
function rollUp(
  verdicts: readonly (
    | ConversationVerdict
    | "failed"
    | "unsupported"
    | "not_applicable"
    | "no_claim"
    | "out_of_scope"
  )[],
): ConversationVerdict {
  // Absent is never pass: a check or conversation with no claims at all
  // (the producer submitted none of its criteria) is not_evaluable, never
  // a vacuous met.
  if (verdicts.length === 0) return "not_evaluable";
  if (
    verdicts.some(
      (v) => v === "not_met" || v === "failed" || v === "unsupported",
    )
  )
    return "not_met";
  // A missing claim nothing accounts for (no_claim) is a gap: unjudged, so
  // never passing.
  if (verdicts.some((v) => v === "not_evaluable" || v === "no_claim"))
    return "not_evaluable";
  // not_applicable counts as passing beside a met ("does not apply" is still
  // an answer), but never alone: a check or conversation whose criteria are
  // ALL not_applicable had nothing checked, so it is not_evaluable, never a
  // vacuous met -- the same rule as evidencebook-skills' roll-up. An
  // out_of_scope judgment ("did not arise") rolls up the same way, and is
  // counted on its own (outOfScopeCount), never as not_applicable.
  if (!verdicts.some((v) => v === "met")) return "not_evaluable";
  return "met";
}

/**
 * The conversation ids a sealed case payload answers to. A case that names
 * the agent model (`case.agent_model`, the four-model backfills) is
 * `benchmark:domain:<model>:task-N:trial-T`; the older form without the model
 * is still accepted, so earlier bundles keep matching. The id only picks the
 * candidate: the transcript is tied to the judged case by digest either way.
 */
function sealedCaseIds(payload: ObjectValue): string[] {
  const c = isObject(payload.case) ? payload.case : undefined;
  if (c === undefined) return [];
  const parts = [c.benchmark, c.domain, c.task_id, c.trial].map((v) =>
    typeof v === "string" || typeof v === "number" ? String(v) : undefined,
  );
  if (parts.some((v) => v === undefined)) return [];
  const ids = [`${parts[0]}:${parts[1]}:task-${parts[2]}:trial-${parts[3]}`];
  const model = asString(c.agent_model);
  if (model !== undefined && model.length > 0)
    ids.unshift(
      `${parts[0]}:${parts[1]}:${model}:task-${parts[2]}:trial-${parts[3]}`,
    );
  return ids;
}

function transcriptTurns(payload: ObjectValue): TranscriptTurn[] | undefined {
  const interaction = isObject(payload.agent_interaction)
    ? payload.agent_interaction
    : undefined;
  if (interaction === undefined || !Array.isArray(interaction.messages))
    return undefined;
  return interaction.messages.flatMap((m): TranscriptTurn[] => {
    if (!isObject(m)) return [];
    const role = asString(m.role) ?? "unknown";
    const content = asString(m.content);
    const calls = Array.isArray(m.tool_calls) ? m.tool_calls : [];
    return [
      {
        role,
        ...(content === undefined ? {} : { content }),
        toolCalls: calls.flatMap((call): TranscriptToolCall[] =>
          isObject(call)
            ? [
                {
                  name: asString(call.name) ?? "unnamed",
                  arguments: JSON.stringify(call.arguments ?? null),
                },
              ]
            : [],
        ),
      },
    ];
  });
}

/**
 * The capsule a cited record sealed, as far as this bundle shows it: its id,
 * its agent_input commitment and that input. For an evidence-book record it is
 * the carried capsule's; for a plain record, the record's own. Either way a
 * `disclosed` input has been checked against the commitment.
 */
function sealedInput(record: CitedRecord): {
  record: CitedRecord;
  capsuleId: string | undefined;
  digest: string | undefined;
  input: CitedRecord["agentInput"];
} {
  return record.carriedInput === undefined &&
    record.carriedCapsuleId === undefined
    ? {
        record,
        capsuleId: record.capsuleId,
        digest: record.agentInputDigest,
        input: record.agentInput,
      }
    : {
        record,
        capsuleId: record.carriedCapsuleId,
        digest: record.carriedInputDigest,
        input: record.carriedInput ?? { state: "withheld" },
      };
}

/** See `ConversationTranscript`. Reads only cited records, never anything uncited. */
export function findTranscript(
  result: ResultRoot,
  conversationId: string,
  claims: readonly ResultClaim[],
  sourceCapsuleId: string | undefined,
  caseFrom: "reports" | "claims" = "reports",
): ConversationTranscript {
  const records: CitedRecord[] = [];
  const seen = new Set<string>();
  for (const claim of claims)
    for (const ref of claim.evidence.slice(1)) {
      if (seen.has(ref.digest)) continue;
      seen.add(ref.digest);
      const record = result.records.get(ref.digest);
      if (record !== undefined) records.push(record);
    }
  const sealed = records.map(sealedInput);
  const carriers = sealed.flatMap((s) => {
    if (s.input.state !== "disclosed" || !isObject(s.input.payload)) return [];
    const turns = transcriptTurns(s.input.payload);
    return turns === undefined
      ? []
      : [{ ...s, payload: s.input.payload, turns }];
  });
  if (carriers.length === 0) return { state: "absent" };
  if (sourceCapsuleId === undefined)
    return {
      state: "mismatch",
      reason: "the reports do not agree on one case record",
    };
  const caseRecord = sealed.find((s) => s.capsuleId === sourceCapsuleId);
  if (caseRecord?.digest === undefined)
    return {
      state: "mismatch",
      reason: `the case record the reports name (${sourceCapsuleId}) is not cited, so the transcript cannot be tied to it`,
    };
  const tied = {
    caseRecordId: caseRecord.record.capsuleId,
    inputDigest: caseRecord.digest,
  };
  if (caseFrom === "claims") {
    // No report names the case: the claims do. Draw the case's own
    // conversation, as "cited", never "verified". The case record's own
    // disclosed input is its conversation (checked against its commitment
    // when resolved); a different record counts only when it commits to the
    // same input. A record is never compared with itself as a tie.
    const isCase = (c: { record: CitedRecord }) =>
      c.record === caseRecord.record;
    const ordered = [
      ...carriers.filter(isCase),
      ...carriers.filter((c) => !isCase(c)),
    ];
    for (const carrier of ordered) {
      if (
        (isCase(carrier) || carrier.digest === caseRecord.digest) &&
        sealedCaseIds(carrier.payload).includes(conversationId)
      )
        return {
          state: "cited",
          turns: carrier.turns,
          transcriptRecordId: carrier.record.capsuleId,
          ...tied,
          reason:
            "the claims cite this case; the judge's reports are withheld, so which conversation the judge read is not shown",
        };
    }
    return {
      state: "mismatch",
      reason:
        "a cited transcript does not commit to the same input as the case record the claims cite",
    };
  }
  for (const carrier of carriers) {
    if (
      carrier.digest === caseRecord.digest &&
      sealedCaseIds(carrier.payload).includes(conversationId)
    )
      return {
        state: "verified",
        turns: carrier.turns,
        transcriptRecordId: carrier.record.capsuleId,
        ...tied,
      };
  }
  return {
    state: "mismatch",
    reason:
      "a cited transcript does not commit to the same input as the case record the judge read",
  };
}

function groupClaims(
  result: ResultRoot,
  terms: OutcomeReportTerms,
  caseDays?: CaseDays,
): {
  conversations: Conversation[];
  days: Map<string, Conversation[]>;
  notYetInForce: Conversation[];
} {
  const order = checksById(terms);
  const byConversation = new Map<string, ResultClaim[]>();
  for (const claim of result.claims) {
    // Calibration claims (type "calibration") and anything else this card
    // does not recognize are never grouped as a conversation criterion,
    // enforced on the claim's own type -- not left to coincide with the
    // id-shape check below, which a future claim type could otherwise
    // satisfy by accident.
    if (claim.type !== REQUIREMENT_CLAIM) continue;
    const grouping = parseClaimGrouping(claim);
    if (grouping === undefined || !order.has(grouping.checkId)) continue;
    const list = byConversation.get(grouping.conversationId) ?? [];
    list.push(claim);
    byConversation.set(grouping.conversationId, list);
  }
  // Result v0 section 3: a missing claim inside a covered requirement reads
  // as not applicable only when the Result's excluded_not_applicable can
  // account for it. The count names no requirement, so it accounts for all
  // the missing claims or for none of them. A listed requirement no claim
  // cites that this card draws no criterion for (another contract's, or one
  // without the `<check>.<criterion>` shape) still used up one exclusion.
  const contractRef = packRef(terms);
  const cited = new Set(
    result.claims.map((claim) =>
      JSON.stringify([claim.contractRef, claim.requirementRef]),
    ),
  );
  const reserved = (result.requirementsCovered ?? []).filter(
    (ref) =>
      !cited.has(JSON.stringify([ref.contractRef, ref.requirementRef])) &&
      (ref.contractRef !== contractRef ||
        criterionRef(ref.requirementRef) === undefined),
  ).length;
  // A conversation whose every drawn claim is later has no in-force
  // criterion: it is outside the population, so its missing claims neither
  // draw an entry nor use up an exclusion (Result v0 section 4.3).
  const allLater = new Set<string>();
  for (const [conversationId, claims] of byConversation) {
    const drawn = terms.checks.flatMap((check) =>
      check.criteria.flatMap((criterion) => {
        const claim = claims.find(
          (candidate) =>
            candidate.requirementRef === `${check.id}.${criterion.id}`,
        );
        return claim === undefined ? [] : [claim];
      }),
    );
    if (drawn.length > 0 && drawn.every((c) => c.later && !c.failed))
      allLater.add(conversationId);
  }
  let missing = 0;
  for (const [conversationId, claims] of byConversation)
    if (!allLater.has(conversationId))
      for (const check of terms.checks)
        for (const criterion of check.criteria)
          if (
            !claims.some(
              (candidate) =>
                candidate.requirementRef === `${check.id}.${criterion.id}`,
            )
          )
            missing += 1;
  const missingVerdict =
    missing <= result.coverage.excludedNotApplicable - reserved
      ? "not_applicable"
      : "no_claim";
  const conversations: Conversation[] = [];
  const notYetInForce: Conversation[] = [];
  const byDay = new Map<string, Conversation[]>();
  for (const [conversationId, claims] of byConversation) {
    const criteria: ConversationCriterion[] = [];
    const laterCriteria: ConversationCriterion[] = [];
    const isAllLater = allLater.has(conversationId);
    for (const check of terms.checks) {
      for (const criterion of check.criteria) {
        const claim = claims.find(
          (candidate) =>
            candidate.requirementRef === `${check.id}.${criterion.id}`,
        );
        if (claim === undefined) {
          // No claim for this criterion in this conversation. Evidence Result
          // v0 has no verdict value for not_applicable: evidencebook-skills'
          // result_v0.py seals a not_applicable criterion with no claim at
          // all, counted only in the bundle-wide
          // aggregate.coverage.excluded_not_applicable. It reads as
          // not_applicable only when that count accounts for every missing
          // claim (missingVerdict above); otherwise it is a gap. Which
          // criterion an exclusion belongs to cannot be verified from this
          // document alone (no digest, no rationale survives the exclusion);
          // flagged here as the known limit, not hidden.
          if (!isAllLater)
            criteria.push({
              checkId: check.id,
              criterionId: criterion.id,
              verdict: missingVerdict,
            });
          continue;
        }
        // Result v0 section 4.3: a claim not yet in force is readiness only,
        // outside the population: kept apart in `laterCriteria`, never in a
        // tally, unless it failed verification: a failure is still drawn.
        const target = claim.later && !claim.failed ? laterCriteria : criteria;
        const judgment = reportPayload(result.records, claim);
        const rationale = judgment ? asString(judgment.rationale) : undefined;
        const reasonCode = judgment
          ? asString(judgment.reason_code)
          : undefined;
        const sourceCapsuleId = judgment
          ? asString(judgment.source_capsule_id)
          : undefined;
        const judgePinDigest = judgment
          ? asString(judgment.judge_pin_digest)
          : undefined;
        const clauseClaim =
          judgment !== undefined &&
          asString(judgment.clause_id) === `${check.id}.${criterion.id}`
            ? asString(judgment.clause_claim)
            : undefined;
        const { probabilities, confidence } =
          parseJudgeProbabilities(rationale);
        const cited = claim.evidence[0]?.digest;
        const record =
          cited === undefined ? undefined : result.records.get(cited);
        target.push({
          checkId: check.id,
          criterionId: criterion.id,
          claim,
          verdict: drawnVerdict(claim),
          ...(rationale === undefined ? {} : { rationale }),
          ...(reasonCode === undefined ? {} : { reasonCode }),
          ...(probabilities === undefined ? {} : { probabilities }),
          ...(confidence === undefined ? {} : { confidence }),
          ...(cited === undefined ? {} : { reportCapsuleId: cited }),
          ...(record?.bookRecordId === undefined
            ? {}
            : { reportRecordId: record.bookRecordId }),
          ...(sourceCapsuleId === undefined ? {} : { sourceCapsuleId }),
          ...(judgePinDigest === undefined ? {} : { judgePinDigest }),
          reportState: reportState(result.records, claim),
          ...(clauseClaim === undefined || clauseClaim.trim() === ""
            ? {}
            : { clauseClaim }),
        });
      }
    }
    // The first day any of the conversation's reports gives: one report
    // that states none does not leave the judging undated.
    const judgedDay =
      [...criteria, ...laterCriteria]
        .map((c) =>
          c.claim === undefined
            ? undefined
            : reportSealedDay(result.records, c.claim),
        )
        .find((day) => day !== undefined) ?? dayOf(undefined);
    const checkVerdicts = new Map<string, ConversationVerdict>();
    for (const check of terms.checks) {
      const forCheck = criteria.filter((c) => c.checkId === check.id);
      checkVerdicts.set(check.id, rollUp(forCheck.map((c) => c.verdict)));
    }
    const sources = new Set(
      [...criteria, ...laterCriteria].flatMap((c) =>
        c.sourceCapsuleId === undefined ? [] : [c.sourceCapsuleId],
      ),
    );
    // No report names the case because every report is withheld: take the
    // one case capsule the claims themselves cite, when they agree on one.
    // claimsCitedCase refuses otherwise (disclosed reports that name no
    // case, mismatched reports), so the case then stays unresolved and the
    // transcript is never verified against a case no report named.
    let caseFrom: Conversation["caseFrom"] = "reports";
    if (sources.size === 0) {
      const cited = claimsCitedCase(
        result.records,
        conversationId,
        claims,
        result.claims,
      );
      if (cited !== undefined) {
        sources.add(cited);
        caseFrom = "claims";
      }
    }
    const hostDay = hostCaseDay(caseDays, claims);
    const dated: ConversationDate =
      hostDay !== undefined
        ? { basis: "source", date: hostDay }
        : conversationDate(
            caseRecord(
              result,
              claims,
              sources.size === 1 ? [...sources][0]! : undefined,
            ),
            judgedDay,
          );
    const date = dated.date;
    const conversation: Conversation = {
      conversationId,
      transcript: findTranscript(
        result,
        conversationId,
        claims,
        sources.size === 1 ? [...sources][0]! : undefined,
        caseFrom,
      ),
      ...(sources.size === 1
        ? { sourceCapsuleId: [...sources][0]!, caseFrom }
        : {}),
      day: date,
      dated,
      judgedDay,
      criteria,
      notYetInForce: laterCriteria,
      checkVerdicts,
      verdict: rollUp(criteria.map((c) => c.verdict)),
    };
    if (isAllLater) {
      notYetInForce.push(conversation);
      continue;
    }
    conversations.push(conversation);
    const dayList = byDay.get(date) ?? [];
    dayList.push(conversation);
    byDay.set(date, dayList);
  }
  const byId = (a: Conversation, b: Conversation): number =>
    a.day === b.day
      ? a.conversationId.localeCompare(b.conversationId)
      : a.day.localeCompare(b.day);
  conversations.sort(byId);
  notYetInForce.sort(byId);
  return { conversations, days: byDay, notYetInForce };
}

/** Every criterion's tier, read from the claims that cite it -- see `CriterionTierReading`. A criterion with zero claims anywhere in this bundle reads "unknown"; one whose claims disagree reads "mixed", never an arbitrary pick. */
function criterionTiers(
  terms: OutcomeReportTerms,
  conversations: readonly Conversation[],
): Map<string, CriterionTierReading> {
  const tiers = new Map<string, CriterionTierReading>();
  for (const check of terms.checks) {
    for (const criterion of check.criteria) {
      const ref = `${check.id}.${criterion.id}`;
      const seen = new Set<Tier>();
      for (const conversation of conversations)
        for (const c of conversation.criteria)
          if (
            c.checkId === check.id &&
            c.criterionId === criterion.id &&
            c.claim !== undefined
          )
            seen.add(c.claim.tier);
      tiers.set(
        ref,
        seen.size === 0 ? "unknown" : seen.size === 1 ? [...seen][0]! : "mixed",
      );
    }
  }
  return tiers;
}

function pinComponents(value: unknown): JudgePinComponents | undefined {
  if (!isObject(value)) return undefined;
  const modelId = asString(value.model_id);
  const promptDigest = asString(value.prompt_digest);
  const axesDigest = asString(value.axes_digest);
  if (
    modelId === undefined ||
    promptDigest === undefined ||
    axesDigest === undefined
  )
    return undefined;
  const modelVersion = asString(value.model_version);
  return {
    modelId,
    ...(modelVersion === undefined ? {} : { modelVersion }),
    promptDigest,
    axesDigest,
    ...(isObject(value.sampling_params)
      ? { samplingParams: value.sampling_params }
      : {}),
  };
}

/** The exact object capsule-cli's `judgePinDigest` digests: absent model_version and sampling_params are JSON null there, never omitted. */
function pinPreimage(pin: JudgePinComponents): ObjectValue {
  return {
    model_id: pin.modelId,
    model_version: pin.modelVersion ?? null,
    sampling_params: pin.samplingParams ?? null,
    prompt_digest: pin.promptDigest,
    axes_digest: pin.axesDigest,
  } as ObjectValue;
}

function buildRunInfo(
  result: ResultRoot,
  conversations: readonly Conversation[],
): OutcomeReportRunInfo {
  const claimContracts = new Set<string>();
  const reportContracts = new Set<string>();
  const pins = new Set<string>();
  const components = new Map<string, JudgePinComponents>();
  for (const conversation of conversations) {
    for (const criterion of conversation.criteria) {
      const claim = criterion.claim;
      if (claim === undefined) continue;
      claimContracts.add(claim.contractRef);
      const payload = reportPayload(result.records, claim);
      const contract =
        asString(payload?.contract_ref) ?? asString(payload?.contract);
      if (contract !== undefined) reportContracts.add(contract);
      const pin = asString(payload?.judge_pin_digest);
      if (pin !== undefined) pins.add(pin);
      const parts = pinComponents(payload?.judge_pin);
      if (parts !== undefined)
        components.set(JSON.stringify(pinPreimage(parts)), parts);
    }
  }
  const contracts = claimContracts.size > 0 ? claimContracts : reportContracts;
  // Vacuously pinned on zero conversations, same as v1's every()-on-empty
  // rule: "no cited runs disagree" is true when there are none to disagree.
  const pinned = contracts.size <= 1 && pins.size <= 1 && components.size <= 1;
  const counted = withheldReports(
    result.records,
    conversations.flatMap((c) =>
      c.criteria.flatMap((cr) => (cr.claim === undefined ? [] : [cr.claim])),
    ),
  );
  return {
    ...(counted.withheld > 0 ? { reportsWithheld: counted.withheld } : {}),
    ...(counted.mismatched > 0
      ? { reportsMismatched: counted.mismatched }
      : {}),
    ...(counted.unreadable > 0
      ? { reportsUnreadable: counted.unreadable }
      : {}),
    ...(counted.invalid > 0 ? { reportsInvalid: counted.invalid } : {}),
    ...(counted.unchecked > 0 ? { reportsUnchecked: counted.unchecked } : {}),
    ...(counted.withheld +
      counted.mismatched +
      counted.unreadable +
      counted.invalid +
      counted.unchecked >
    0
      ? { reportsCited: counted.total }
      : {}),
    ...(contracts.size === 1 ? { contract: [...contracts][0]! } : {}),
    ...(pins.size === 1 ? { judgePinDigest: [...pins][0]! } : {}),
    ...(pins.size === 1 && components.size === 1
      ? { judgePin: [...components.values()][0]! }
      : {}),
    pinned,
  };
}

/**
 * Recompute the judge pin digest from the components the reports carry and
 * record whether it matches the sealed `judge_pin_digest`. Async (WebCrypto)
 * and therefore separate from `buildOutcomeReportModel`; the view runs it
 * before drawing "What ran", and draws the components only on a match.
 */
export async function verifyJudgePin(
  runInfo: OutcomeReportRunInfo,
): Promise<OutcomeReportRunInfo> {
  if (runInfo.judgePin === undefined || runInfo.judgePinDigest === undefined)
    return runInfo;
  let recomputes = false;
  try {
    recomputes =
      (await jsonDigest(pinPreimage(runInfo.judgePin))) ===
      runInfo.judgePinDigest;
  } catch {
    recomputes = false;
  }
  return { ...runInfo, judgePinRecomputes: recomputes };
}

/** See `CalibrationRating.judged`. */
function judgedCase(
  result: ResultRoot,
  caseDigest: string,
): CalibrationRating["judged"] {
  const citing = result.claims.filter(
    (claim) =>
      claim.type === REQUIREMENT_CLAIM &&
      !claim.failed &&
      claim.evidence.some((ref) => ref.digest === caseDigest),
  );
  const first = citing[0];
  if (first === undefined) return undefined;
  const settled = citing.every(
    (claim) =>
      claim.requirementRef === first.requirementRef &&
      claim.verdict === first.verdict,
  );
  return settled
    ? {
        claimId: first.id,
        requirementRef: first.requirementRef,
        verdict: first.verdict,
      }
    : undefined;
}

/** The rating labels that count in a clause's k and n (the counting convention above). */
const COUNTED_LABELS: ReadonlySet<string> = new Set(["met", "not_met"]);

function buildCalibration(result: ResultRoot): CalibrationReading[] {
  const readings: CalibrationReading[] = [];
  for (const claim of result.claims) {
    if (claim.type !== "calibration") continue;
    const summaries: { digest: string; payload: ObjectValue }[] = [];
    const ratings: CalibrationRating[] = [];
    let ratingsNotMatching = 0;
    // A digest cited twice is one citation: a summary cited twice is not
    // ambiguous, and a rating cited twice counts once.
    for (const digest of new Set(claim.evidence.map((ref) => ref.digest))) {
      const payload = citedPayload(result.records, digest);
      if (payload === undefined) continue;
      if (payload.record_version === CALIBRATION_SUMMARY_V1)
        summaries.push({ digest, payload });
      else if (payload.record_version === HUMAN_RATING_V1) {
        const rating = readHumanRating(payload);
        if (rating === undefined) {
          ratingsNotMatching += 1;
          continue;
        }
        const judged = judgedCase(result, rating.ratedCase.digest);
        ratings.push({
          digest,
          rating,
          ...(judged === undefined
            ? {}
            : {
                judged,
                ...(COUNTED_LABELS.has(rating.label) &&
                COUNTED_LABELS.has(judged.verdict)
                  ? { agrees: rating.label === judged.verdict }
                  : {}),
              }),
        });
      }
    }
    // A claim that cites no disclosed summary yields no reading, as before.
    const first = summaries[0];
    if (first === undefined) continue;
    const base = {
      claim,
      summaryDigest: first.digest,
      ratings,
      ratingsNotMatching,
      ratingsOutsideClauses: 0,
    };
    if (summaries.length > 1) {
      readings.push({ ...base, state: "ambiguous", clauses: [] });
      continue;
    }
    const summary = readCalibrationSummary(first.payload);
    if (summary === undefined) {
      readings.push({ ...base, state: "not_matching", clauses: [] });
      continue;
    }
    // The stated counts are the record's; the recomputed agreement is
    // checked against them and never replaces them (see
    // CalibrationAgreementCheck). Only agreement is recomputed: drift is the
    // judge re-run against itself, which no human-rating/v1 record carries,
    // so it stays as stated.
    const recomputable =
      ratingsNotMatching === 0 &&
      ratings.every((entry) => entry.judged !== undefined);
    const clauses = summary.clauses.map((tally): CalibrationClause => {
      const bound = recomputable
        ? ratings.filter(
            (entry) =>
              entry.judged!.requirementRef === tally.clauseRef &&
              entry.agrees !== undefined,
          )
        : [];
      if (bound.length === 0)
        return { ...tally, agreementCheck: "not_recomputable" };
      const recomputed = {
        k: bound.filter((entry) => entry.agrees === true).length,
        n: bound.length,
      };
      const stated = tally.agreement;
      const agreementCheck: CalibrationAgreementCheck =
        recomputed.k > stated.k ||
        recomputed.n - recomputed.k > stated.n - stated.k
          ? "mismatch"
          : recomputed.k === stated.k && recomputed.n === stated.n
            ? "matches"
            : "not_recomputable";
      return { ...tally, recomputedAgreement: recomputed, agreementCheck };
    });
    const clauseRefs = new Set(summary.clauses.map((c) => c.clauseRef));
    const ratingsOutsideClauses = ratings.filter(
      (entry) =>
        entry.judged !== undefined &&
        !clauseRefs.has(entry.judged.requirementRef),
    ).length;
    readings.push({
      ...base,
      ratingsOutsideClauses,
      state: "read",
      summary,
      clauses,
    });
  }
  // Readings with a schema-valid summary first, by computed_at then digest;
  // not-matching and ambiguous readings after them, in claim order (the sort
  // is stable).
  readings.sort((a, b) => {
    if (a.summary === undefined || b.summary === undefined)
      return Number(a.summary === undefined) - Number(b.summary === undefined);
    return (
      a.summary.computedAt.localeCompare(b.summary.computedAt) ||
      a.summaryDigest.localeCompare(b.summaryDigest)
    );
  });
  return readings;
}

/**
 * From the cited human ratings bound to a judged claim, in readings whose
 * summary matches its schema -- never from the claims' own verdicts alone,
 * which is where "resolved" is recomputed from above. held: the judge said
 * met and the rater said not_met; added: the judge said not_met and the rater
 * said met. Any other label or verdict counts as neither. A rating cited by
 * more than one claim counts once (by its digest).
 */
function heldAndAdded(readings: readonly CalibrationReading[]): {
  held: number;
  added: number;
} {
  let held = 0,
    added = 0;
  const seen = new Set<string>();
  for (const reading of readings) {
    if (reading.state !== "read") continue;
    for (const { digest, rating, judged } of reading.ratings) {
      if (judged === undefined || seen.has(digest)) continue;
      seen.add(digest);
      if (judged.verdict === "met" && rating.label === "not_met") held += 1;
      else if (judged.verdict === "not_met" && rating.label === "met")
        added += 1;
    }
  }
  return { held, added };
}

function missedReasonGroups(
  terms: OutcomeReportTerms,
  conversations: readonly Conversation[],
): MissedReasonGroup[] {
  const labelOf = (checkId: string, criterionId: string): string => {
    const check = terms.checks.find((c) => c.id === checkId);
    const criterion = check?.criteria.find((c) => c.id === criterionId);
    return criterion === undefined
      ? `${checkId}.${criterionId}`
      : `${criterion.label} (${check!.question})`;
  };
  // A reason_code is only ever shown by its human label, read from
  // terms.reasonCodes -- a code with no entry there is treated exactly like
  // no code at all (REASONS: never a raw code on the page, whatever the
  // record carries).
  const labelledReasonCode = (code: string | undefined): string | undefined =>
    code === undefined ? undefined : terms.reasonCodes[code];
  const groups = new Map<string, Conversation[]>();
  const structured = new Map<string, boolean>();
  const labels = new Map<string, string>();
  for (const conversation of conversations) {
    if (conversation.verdict === "met") continue;
    // A genuine miss (not_met/failed/unsupported) outranks a mere
    // not_evaluable: grouping prefers to name what actually failed. Only
    // when nothing failed outright -- the conversation missed solely
    // because a criterion couldn't be judged -- does a not_evaluable
    // criterion become the reason. Falling back to criteria[0] here would
    // pick an arbitrary MET criterion whenever the true cause is
    // not_evaluable and isn't the first one in check order.
    const failing = conversation.criteria.filter(
      (c) =>
        c.verdict === "not_met" ||
        c.verdict === "failed" ||
        c.verdict === "unsupported",
    );
    const notEvaluable = conversation.criteria.filter(
      (c) => c.verdict === "not_evaluable" || c.verdict === "no_claim",
    );
    const first = failing[0] ?? notEvaluable[0];
    if (first === undefined) continue;
    const label = labelledReasonCode(first.reasonCode);
    const key =
      label !== undefined
        ? first.reasonCode!
        : `${first.checkId}.${first.criterionId}`;
    const list = groups.get(key) ?? [];
    list.push(conversation);
    groups.set(key, list);
    structured.set(key, label !== undefined);
    labels.set(key, label ?? labelOf(first.checkId, first.criterionId));
  }
  return [...groups.entries()]
    .map(([key, convos]) => ({
      key,
      label: labels.get(key)!,
      structured: structured.get(key)!,
      conversations: convos,
    }))
    .sort((a, b) => b.conversations.length - a.conversations.length);
}

/**
 * Every criterion's wording, from the sealed evidence only: the
 * `clause_claim` its cited reports carry when they all agree, else "not
 * stated" (or the disagreement, labelled). See `CriterionWording`.
 */
export function criterionWordings(
  terms: OutcomeReportTerms,
  conversations: readonly Conversation[],
): Map<string, CriterionWording> {
  const out = new Map<string, CriterionWording>();
  for (const check of terms.checks) {
    for (const criterion of check.criteria) {
      const sealed = new Set<string>();
      for (const conversation of conversations)
        for (const c of conversation.criteria)
          if (
            c.checkId === check.id &&
            c.criterionId === criterion.id &&
            c.clauseClaim !== undefined
          )
            sealed.add(c.clauseClaim);
      const ref = `${check.id}.${criterion.id}`;
      if (sealed.size === 1)
        out.set(ref, { text: [...sealed][0]!, source: "sealed" });
      else
        out.set(ref, {
          text: NOT_STATED,
          source: sealed.size === 0 ? "unstated" : "mixed",
        });
    }
  }
  return out;
}

/** The one Evidence Contract record the bundle cites for `contractRef`, when it does. */
function citedContract(
  result: ResultRoot,
  contractRef: string,
): ObjectValue | undefined {
  for (const record of result.records.values()) {
    const input = record.carriedInput ?? record.agentInput;
    if (input.state !== "disclosed" || !isObject(input.payload)) continue;
    const doc = input.payload;
    const id = asString(doc.id);
    const version = asString(doc.version);
    if (
      id !== undefined &&
      version !== undefined &&
      Array.isArray(doc.requirements) &&
      `${id}@${version}` === contractRef
    )
      return doc;
  }
  return undefined;
}

/**
 * The terms this card prints, read from the bundle (see
 * `OutcomeReportTerms`): checks and criteria from the requirement claims'
 * `requirement_ref`s, in the order the claims first name them; pack id and
 * version from the one `contract_ref` they all name; the outcome statement
 * from a cited Evidence Contract record for that contract. Anything else
 * reads `NOT_STATED`.
 */
export function readOutcomeReportTerms(result: ResultRoot): OutcomeReportTerms {
  const checks = new Map<string, string[]>();
  const contracts = new Set<string>();
  for (const claim of result.claims) {
    if (claim.type !== REQUIREMENT_CLAIM) continue;
    const grouping = parseClaimGrouping(claim);
    if (grouping === undefined) continue;
    contracts.add(claim.contractRef);
    const criteria = checks.get(grouping.checkId) ?? [];
    if (!criteria.includes(grouping.criterionId))
      criteria.push(grouping.criterionId);
    checks.set(grouping.checkId, criteria);
  }
  const contractRef = contracts.size === 1 ? [...contracts][0]! : undefined;
  // Result v0 section 3: a covered requirement no claim cites (one excluded
  // everywhere) is still a criterion of the run. Without the list, every
  // requirement of the cited contract is covered.
  const contract =
    contractRef === undefined ? undefined : citedContract(result, contractRef);
  const coveredRefs =
    result.requirementsCovered === undefined
      ? contractCriteria(contract)
      : result.requirementsCovered
          .filter((covered) => covered.contractRef === contractRef)
          .map((covered) => covered.requirementRef);
  for (const ref of coveredRefs) {
    const split = criterionRef(ref);
    if (split === undefined) continue;
    const criteria = checks.get(split.checkId) ?? [];
    if (!criteria.includes(split.criterionId)) criteria.push(split.criterionId);
    checks.set(split.checkId, criteria);
  }
  const at = contractRef?.lastIndexOf("@") ?? -1;
  const outcome = Array.isArray(contract?.requirements)
    ? contract.requirements.find(
        (r): r is ObjectValue =>
          isObject(r) &&
          r.profile === "outcome" &&
          asString(r.statement) !== undefined,
      )
    : undefined;
  return {
    pack: {
      id:
        contractRef === undefined || at <= 0
          ? NOT_STATED
          : contractRef.slice(0, at),
      version:
        contractRef === undefined || at <= 0 || at === contractRef.length - 1
          ? NOT_STATED
          : contractRef.slice(at + 1),
      outcomeStatement: asString(outcome?.statement) ?? NOT_STATED,
      locked: NOT_STATED,
      agreement: NOT_STATED,
      resolutionRule: RESOLUTION_RULE,
    },
    checks: [...checks.entries()].map(([id, criteria]) => ({
      id,
      question: readableId(id),
      description: NOT_STATED,
      icon: "check",
      criteria: criteria.map((criterionId) => ({
        id: criterionId,
        label: readableId(criterionId),
        text: NOT_STATED,
      })),
    })),
    reasonCodes: {},
  };
}

/**
 * The cited contract's criteria outside `requirements_covered` (Result v0
 * section 3): not run. Only when the Result lists what it covered, and only
 * the contract's `<checkId>.<criterionId>` requirements, the ones this card
 * draws as criteria.
 */
function notRunCriteria(
  result: ResultRoot,
  terms: OutcomeReportTerms,
): string[] {
  const covered = result.requirementsCovered;
  const contractRef = packRef(terms);
  if (covered === undefined || contractRef === undefined) return [];
  const listed = new Set(
    covered
      .filter((ref) => ref.contractRef === contractRef)
      .map((ref) => ref.requirementRef),
  );
  return contractCriteria(citedContract(result, contractRef)).filter(
    (id) => !listed.has(id),
  );
}

/** The contract's requirement ids this card draws as criteria: the `<checkId>.<criterionId>` ones, each once, in order. */
function contractCriteria(contract: ObjectValue | undefined): string[] {
  const ids: string[] = [];
  for (const requirement of (contract?.requirements as unknown[]) ?? []) {
    const id = isObject(requirement) ? asString(requirement.id) : undefined;
    if (id !== undefined && criterionRef(id) !== undefined && !ids.includes(id))
      ids.push(id);
  }
  return ids;
}

/** The `<contract_id>@<version>` the terms name, when they name one. */
function packRef(terms: OutcomeReportTerms): string | undefined {
  return terms.pack.id === NOT_STATED || terms.pack.version === NOT_STATED
    ? undefined
    : `${terms.pack.id}@${terms.pack.version}`;
}

/** How a set of dated conversations is dated as a whole: the outcome card's `dating`. */
export function buildDating(
  conversations: readonly {
    readonly dated: ConversationDate;
    readonly judgedDay: string;
  }[],
): OutcomeReportDating {
  const counts = { source: 0, record: 0, judged: 0 };
  for (const c of conversations) counts[c.dated.basis] += 1;
  const used = (Object.keys(counts) as ConversationDate["basis"][]).filter(
    (basis) => counts[basis] > 0,
  );
  return {
    basis:
      used.length === 1 ? used[0]! : used.length === 0 ? "judged" : "mixed",
    counts,
    judgedDays: [...new Set(conversations.map((c) => c.judgedDay))].sort(),
    zoneNotStated: conversations.filter((c) => c.dated.zone === "not-stated")
      .length,
  };
}

export function buildOutcomeReportModel(
  result: ResultRoot,
  options: OutcomeReportOptions,
): OutcomeReportModel {
  const terms = readOutcomeReportTerms(result);
  const { conversations, days, notYetInForce } = groupClaims(
    result,
    terms,
    options.caseDays,
  );
  const dayList: OutcomeReportDay[] = [...days.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([date, convos]) => ({
      date,
      // No evaluation-report/v1 record carries a day-level policy-change
      // flag (that was a property of v1's invented day wrapper, which this
      // real data shape has no analogue for) -- absent is never pass, so
      // this reads null until a real day-summary record exists to cite.
      policyChanged: null,
      conversations: convos,
      resolvedCount: convos.filter((c) => c.verdict === "met").length,
      judgedDays: [...new Set(convos.map((c) => c.judgedDay))].sort(),
    }));
  const calibration = buildCalibration(result);
  const { held, added } = heldAndAdded(calibration);
  const checkPassCounts = new Map<string, number>();
  for (const check of terms.checks)
    checkPassCounts.set(
      check.id,
      conversations.filter((c) => c.checkVerdicts.get(check.id) === "met")
        .length,
    );
  const resolvedCount = conversations.filter((c) => c.verdict === "met").length;
  const countOf = (verdict: ConversationCriterion["verdict"]): number =>
    conversations.reduce(
      (sum, c) =>
        sum + c.criteria.filter((cr) => cr.verdict === verdict).length,
      0,
    );
  const notApplicableCount = countOf("not_applicable");
  const outOfScopeCount = countOf("out_of_scope");
  const noClaimCount = countOf("no_claim");
  return {
    terms,
    options,
    days: dayList,
    dating: buildDating(conversations),
    conversations,
    notYetInForce,
    runInfo: buildRunInfo(result, conversations),
    calibration,
    checkPassCounts,
    missedReasons: missedReasonGroups(terms, conversations),
    criterionTiers: criterionTiers(terms, conversations),
    criterionWording: criterionWordings(terms, conversations),
    resolvedCount,
    missedCount: conversations.length - resolvedCount,
    totalCount: conversations.length,
    heldCount: held,
    addedCount: added,
    notApplicableCount,
    outOfScopeCount,
    noClaimCount,
    notRun: notRunCriteria(result, terms),
    capsuleId: result.capsuleId,
  };
}
