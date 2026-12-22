// The standard_history card check of the company copy of standard-history-v0.md (SH): the
// six card properties of SH §6 for the tokens standard_history/1 to /8, and
// the two per-deal rules a page that lists a holder's deals needs. A port of
// the Python reference `agent_action_capsule.standard_history` (`check_card`,
// `is_standard`, `_check_entry`, `_in_window`), which reads /1 to /5, and for
// /6 to /8 of the company's `evidencebook.standard_history`; Go's `standardhistory.CheckAs`
// gives the same results. The company-held standard-history-v0 and
// standard-history-reader vectors are its tests in every language.
//
// This checks a company card: this repository's REGISTRY.md registers none of these tokens, and the
// company spec defines them. The code stays here because company consumers import it.
//
// Inputs are JSON values as `JSON.parse` returns them, or as
// `decodeStrictJson` does, whose `JsonNumber` keeps a number's spelling. The
// spelling matters in one place: a deal amount's `assetScale` must be an
// integer, and `2.0` is one only after `JSON.parse` has dropped the `.0`, so
// only `JsonNumber` input refuses it as Python and Go do.

import { JsonNumber, setMember } from "./json.js";
import { nestedTooDeep } from "./nesting.js";

/** SH §3: the card token (the default request token). */
export const STANDARD_HISTORY_1 = "standard_history/1";
/** SH §4, §5.3: /2 also counts the counted deals with no recorded amount, in `unpriced`. */
export const STANDARD_HISTORY_2 = "standard_history/2";
/** SH §11: /3 counts each deal's outcome from its term rows (a shelf log). */
export const STANDARD_HISTORY_3 = "standard_history/3";
/** SH §12: /4 is /3 except that it leaves no deal out for want of a witness time. */
export const STANDARD_HISTORY_4 = "standard_history/4";
/** SH §14: /5 is /4 except that it counts every deal in the window, shop purchases included. */
export const STANDARD_HISTORY_5 = "standard_history/5";
/**
 * SH §15: /6 is /5 with the counts by kind added: returns by who recorded
 * them, condition claims lost, deliveries by who confirmed them, and rows
 * whose kind is not stated.
 */
export const STANDARD_HISTORY_6 = "standard_history/6";
/**
 * SH §16: /7 is /6 with each dispute's ruling counted as provisional or final
 * as of the card's time (`by_outcome` split), and `condition_claims.lost`
 * counting final losses only.
 */
export const STANDARD_HISTORY_7 = "standard_history/7";
/**
 * SH §17: /8 is /7 with two seller tallies added, over the deals the holder
 * provided: `unanswered`, the disputes received still unanswered with the
 * response window passed or still waiting for an answer, and
 * `agreed_forums`, those deals by the forum classes their agreements name.
 */
export const STANDARD_HISTORY_8 = "standard_history/8";
/** The tokens with /6's counts by kind (SH §15, §16, §17). */
const KINDED: readonly string[] = [
  STANDARD_HISTORY_6,
  STANDARD_HISTORY_7,
  STANDARD_HISTORY_8,
];
/** The tokens that count a ruled dispute as provisional or final (SH §16, §17). */
const FINALITIED: readonly string[] = [STANDARD_HISTORY_7, STANDARD_HISTORY_8];
const DERIVATIONS = [
  STANDARD_HISTORY_1,
  STANDARD_HISTORY_2,
  STANDARD_HISTORY_3,
  STANDARD_HISTORY_4,
  STANDARD_HISTORY_5,
  STANDARD_HISTORY_6,
  STANDARD_HISTORY_7,
  STANDARD_HISTORY_8,
] as const;
/** Every token this check reads, in order (frozen; the check keeps its own copy). */
export const STANDARD_HISTORY_DERIVATIONS: typeof DERIVATIONS = Object.freeze([
  ...DERIVATIONS,
] as const);
export type StandardHistoryDerivation =
  (typeof STANDARD_HISTORY_DERIVATIONS)[number];

const PROPERTIES = [
  "card_form",
  "counts_integral",
  "denominator",
  "window_from_policy",
  "as_of",
  "counts_recompute",
] as const;
/** SH §6: the card properties, in the order a verifier reports them (frozen; the check keeps its own copy). */
export const STANDARD_HISTORY_PROPERTIES: typeof PROPERTIES = Object.freeze([
  ...PROPERTIES,
] as const);
export type StandardHistoryProperty =
  (typeof STANDARD_HISTORY_PROPERTIES)[number];
export type StandardHistoryStatus = "PASS" | "FAIL" | "NOT_CHECKED";
export type StandardHistoryProperties = Record<
  StandardHistoryProperty,
  StandardHistoryStatus
>;

/**
 * A malformed input to the check: an unknown request token, a policy window
 * that is not one, a time that is not an IP §5.2 time, or a malformed deal
 * entry. Never thrown for a malformed card, which fails its properties.
 */
export class StandardHistoryInputError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "StandardHistoryInputError";
  }
}

/** The material a verifier holds besides the card (SH §6). Each member is optional. */
export interface StandardHistoryCheckInputs {
  /**
   * The token the card is checked under; standard_history/1 when absent. With
   * a request, the token it named, never the card's own claim: a card stating
   * another token fails `card_form`. A host shown a card with no request (a
   * page reading a card on its own) passes the token it accepts the card as,
   * which may be the card's own `derivation` once the host has checked it is a
   * token the page draws; omitting it reads every such card under /1.
   */
  readonly derivation?: string;
  /** `{digest, window}` (SH §5.1); without it `window_from_policy` is NOT_CHECKED. */
  readonly policy?: unknown;
  /**
   * `{anchor, anchor_time, first_checkpoint_time}`, and under /3 to /8 also
   * `coverage_start_time` (SH §11.7), from a context the caller trusts;
   * without it `as_of` and `counts_recompute` are NOT_CHECKED.
   */
  readonly asOf?: unknown;
  /**
   * Every deal entry the stream holds at the anchor, passed only once the
   * verifier has shown coverage and no payload member the mapping reads is
   * withheld (SH §6, "Handing the material"); without it `counts_recompute`
   * is NOT_CHECKED. The counts are recomputed over the card's own window.
   */
  readonly deals?: unknown;
}

const SHELF: readonly string[] = [
  STANDARD_HISTORY_3,
  STANDARD_HISTORY_4,
  STANDARD_HISTORY_5,
  STANDARD_HISTORY_6,
  STANDARD_HISTORY_7,
  STANDARD_HISTORY_8,
];
/** The tokens that count every deal in the window, shop purchases included (SH §14 to §17). */
const COUNTS_ALL: readonly string[] = [
  STANDARD_HISTORY_5,
  STANDARD_HISTORY_6,
  STANDARD_HISTORY_7,
  STANDARD_HISTORY_8,
];
const COUNTERPARTY_CLASSES = ["person_agent", "business_agent", "shop_preauth"];
const NOT_COUNTED = "shop_preauth";
const HOLDER_KINDS = ["person", "node"];
const CONTROLLER_CLASSES: Readonly<Record<string, string>> = {
  person: "person_declared",
  node: "node_declared",
};
const ROLES = ["provided", "bought"];
const OUTCOMES = ["held", "did_not_hold", "undecided"];
const HAPPENED = ["stamped_by_both", "receipt_only", "no_record"];
const NOT_COUNTED_3 = ["shop_preauth", "no_witness_time"];
const ROW_STATUSES = [
  "not_reached",
  "not_due",
  "no_statement",
  "waiting",
  "uncontested",
  "agreed_so_far",
  "agreed",
  "in_disagreement",
  "in_dispute",
  "ruled",
];
const VALUED = ["waiting", "uncontested", "agreed_so_far", "agreed", "ruled"];
const ROW_VALUES = ["met", "not_met"];
const REMEDIES = ["none", "due", "made", "not_honoured"];
const UNRULED_REMEDIES = ["none", "made"];
const UNMET_STATUSES = ["agreed_so_far", "agreed", "uncontested"];
const OWED_BY = ["holder", "counterparty"];
const LEFT_OUT = ["no_witness_time"];
const SIDES = ["raised", "received"];
const DISPUTE_OUTCOMES = [
  "open",
  "for",
  "against",
  "split",
  "no_finding",
  "withdrawn",
];
/** SH §16.2: a /7 card's by_outcome parts; open and withdrawn are not split. */
const DISPUTE_OUTCOMES_7 = [
  "open",
  "withdrawn",
  "for_provisional",
  "for_final",
  "against_provisional",
  "against_final",
  "split_provisional",
  "split_final",
  "no_finding_provisional",
  "no_finding_final",
];
const FINALITIES = ["provisional", "final", "none"];
const disputeOutcomesOf = (derivation: string): readonly string[] =>
  FINALITIED.includes(derivation) ? DISPUTE_OUTCOMES_7 : DISPUTE_OUTCOMES;
const FORUMS = ["auto", "network", "rail", "external"];
/**
 * SH §17.1: a /8 dispute entry's answer: a valid answer held as of the card's
 * time, however late; none yet with the response window open; none with the
 * window passed; and a dispute withdrawn within the window before any answer.
 */
const ANSWERS = ["answered", "waiting", "unanswered", "withdrawn"];
/**
 * SH §17.3: a /8 card's agreed_forums parts: the deals naming no forum, then
 * each forum class; a deal naming several classes is in each, so they do not
 * partition `of`.
 */
const AGREED_FORUM_PARTS = ["none", ...FORUMS];
// SH §15.1, §15.2: a /6 row result's kind (not_stated for a row agreed
// without one), whose statements its status rests on, and a return result's
// sides and conditions.
const ROW_KINDS = [
  "delivery",
  "condition",
  "warranty",
  "payment",
  "other",
  "not_stated",
];
const STATED_BY = ["none", "holder", "counterparty", "both"];
const STATED_BY_STATUS: Readonly<Record<string, readonly string[]>> = {
  not_due: ["none"],
  no_statement: ["none"],
  waiting: ["holder", "counterparty"],
  uncontested: ["holder", "counterparty"],
  agreed_so_far: ["both"],
  agreed: ["both"],
};
const RETURN_SIDES = ["both", "buyer", "seller"];
const RETURN_CONDITIONS = ["used", "unused", "differs"];
const RETURN_MEMBERS = ["at", "recorded_by", "condition"];
// SH §15.3: the /6 tallies' parts.
const RETURN_PARTS = [
  "both",
  "buyer_only",
  "seller_only",
  "used_both",
  "condition_differs",
];
const DELIVERY_PARTS = ["confirmed_by_buyer", "seller_only", "other"];

// SH §4: each tally's parts. `of` is every tally's denominator.
const TALLIES: readonly (readonly [string, readonly string[]])[] = [
  ["in_window", ["counted", "not_counted"]],
  ["class_missing", ["count"]],
  ["outcomes", OUTCOMES],
  ["roles", ROLES],
  ["happened", HAPPENED],
];
const CARD_MEMBERS = [
  "derivation",
  "holder_kind",
  "controller_class",
  "anchor",
  "since",
  "window",
  "policy",
  "bands",
  "disputes",
  ...TALLIES.map(([name]) => name),
];
const SHELF_MEMBERS = [
  "unpriced",
  "coverage_start",
  "remedied",
  "not_honoured",
  "local_times",
];
/** SH §4: the members of each token's card. */
const MEMBERS: Readonly<Record<string, readonly string[]>> = {
  [STANDARD_HISTORY_1]: CARD_MEMBERS,
  [STANDARD_HISTORY_2]: [...CARD_MEMBERS, "unpriced"],
  [STANDARD_HISTORY_3]: [...CARD_MEMBERS, ...SHELF_MEMBERS, "not_counted"],
  [STANDARD_HISTORY_4]: [...CARD_MEMBERS, ...SHELF_MEMBERS],
  [STANDARD_HISTORY_5]: [...CARD_MEMBERS, ...SHELF_MEMBERS, "shop_preauth"],
  [STANDARD_HISTORY_6]: [
    ...CARD_MEMBERS,
    ...SHELF_MEMBERS,
    "shop_preauth",
    "returns",
    "condition_claims",
    "deliveries",
    "kind_not_stated",
  ],
  [STANDARD_HISTORY_7]: [
    ...CARD_MEMBERS,
    ...SHELF_MEMBERS,
    "shop_preauth",
    "returns",
    "condition_claims",
    "deliveries",
    "kind_not_stated",
  ],
  [STANDARD_HISTORY_8]: [
    ...CARD_MEMBERS,
    ...SHELF_MEMBERS,
    "shop_preauth",
    "returns",
    "condition_claims",
    "deliveries",
    "kind_not_stated",
    "unanswered",
    "agreed_forums",
  ],
};
const BAND_KEYS = ["currency", "decade"];
const MAX_COUNT = Number.MAX_SAFE_INTEGER;

const HEX64 = /^[0-9a-f]{64}$/u;
const MONTH = /^[0-9]{4}-(?:0[1-9]|1[0-2])$/u;
const TIME =
  /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z$/u; // IP §5.2
const VALUE = /^(?:0|[1-9][0-9]*)$/u; // SR "Amounts"
// SR "Amounts" assetCode: an ISO 4217 alphabetic code (BTC included), or a CAIP-19 asset type.
const CURRENCY =
  /^(?:[A-Z]{3}|[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}\/[-a-z0-9]{3,8}:[-.%a-zA-Z0-9]{1,128})$/u;
const INTEGER_SPELLING = /^-?(?:0|[1-9][0-9]*)$/u;

type Obj = Record<string, unknown>;

// ---- JSON values as Python reads them -------------------------------------

function isObj(v: unknown): v is Obj {
  return (
    typeof v === "object" &&
    v !== null &&
    !Array.isArray(v) &&
    !(v instanceof JsonNumber)
  );
}

const has = (o: Obj, key: string): boolean =>
  Object.prototype.hasOwnProperty.call(o, key);
const get = (o: Obj, key: string): unknown =>
  has(o, key) ? o[key] : undefined;

/** A JSON number (never a boolean), as Python's `_is_number`. */
function isNumber(v: unknown): v is number | JsonNumber {
  return typeof v === "number" || v instanceof JsonNumber;
}

function numberOf(v: number | JsonNumber): number {
  return typeof v === "number" ? v : Number(v.raw);
}

/** Whether a number is a JSON integer, as Python's `int` (a `JsonNumber` by its spelling). */
function isIntegerNumber(v: unknown): boolean {
  if (typeof v === "number") return Number.isInteger(v);
  return v instanceof JsonNumber && INTEGER_SPELLING.test(v.raw);
}

/** Python `in` over a tuple of strings: equality, so only a string matches. */
function oneOf(v: unknown, values: readonly string[]): boolean {
  return typeof v === "string" && values.includes(v);
}

/** The same key set (Python `set(a) == set(b)`). */
function sameKeys(o: Obj, keys: readonly string[]): boolean {
  const own = Object.keys(o);
  return own.length === keys.length && keys.every((k) => has(o, k));
}

/** Python `==` over JSON values: numbers by value (a boolean is 0 or 1), objects by key set. */
function pyEqual(a: unknown, b: unknown): boolean {
  const scalar = (v: unknown): number | undefined =>
    typeof v === "boolean" ? Number(v) : isNumber(v) ? numberOf(v) : undefined;
  const x = scalar(a);
  const y = scalar(b);
  if (x !== undefined || y !== undefined) return x === y;
  if (typeof a === "string" || typeof b === "string") return a === b;
  if (a === null || b === null || a === undefined || b === undefined)
    return a === b;
  if (Array.isArray(a) || Array.isArray(b))
    return (
      Array.isArray(a) &&
      Array.isArray(b) &&
      a.length === b.length &&
      a.every((v, i) => pyEqual(v, b[i]))
    );
  if (isObj(a) && isObj(b)) {
    const keys = Object.keys(a);
    return sameKeys(b, keys) && keys.every((k) => pyEqual(a[k], b[k]));
  }
  return false;
}

function inputError(message: string): never {
  throw new StandardHistoryInputError(message);
}

const show = (v: unknown): string => {
  try {
    return JSON.stringify(v instanceof JsonNumber ? v.raw : v) ?? String(v);
  } catch {
    return String(v);
  }
};

function token(derivation: unknown): string {
  if (!oneOf(derivation, DERIVATIONS))
    inputError(`not a standard_history token: ${show(derivation)}`);
  return derivation as string;
}

function tallies(derivation: string): (readonly [string, readonly string[]])[] {
  const t = [...TALLIES];
  if (derivation === STANDARD_HISTORY_3) t.push(["not_counted", NOT_COUNTED_3]);
  if (SHELF.includes(derivation))
    t.push(
      ["remedied", ["count"]],
      ["not_honoured", ["count"]],
      ["local_times", ["count"]],
    );
  if (COUNTS_ALL.includes(derivation)) t.push(["shop_preauth", ["count"]]);
  if (KINDED.includes(derivation))
    t.push(
      ["returns", RETURN_PARTS],
      ["condition_claims", ["lost"]],
      ["deliveries", DELIVERY_PARTS],
      ["kind_not_stated", ["count"]],
    );
  if (derivation === STANDARD_HISTORY_8)
    t.push(
      ["unanswered", ["count", "waiting"]],
      ["agreed_forums", AGREED_FORUM_PARTS],
    );
  return t;
}

// ---- times ------------------------------------------------------------------

/** [year, month, day, hour, minute, second], compared in that order. */
type Instant = readonly [number, number, number, number, number, number];

const leap = (y: number): boolean =>
  (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
const monthDays = (y: number, m: number): number =>
  m === 2 ? (leap(y) ? 29 : 28) : [4, 6, 9, 11].includes(m) ? 30 : 31;

/** An IP §5.2 time: a real UTC instant from year 1, as Python's `datetime` reads it. */
function time(text: unknown): Instant {
  const m = typeof text === "string" ? TIME.exec(text) : null;
  if (m !== null) {
    const t = m.slice(1).map(Number) as unknown as Instant;
    const [y, mo, d, h, mi, s] = t;
    if (
      y >= 1 &&
      mo >= 1 &&
      mo <= 12 &&
      d >= 1 &&
      d <= monthDays(y, mo) &&
      h <= 23 &&
      mi <= 59 &&
      s <= 59
    )
      return t;
  }
  return inputError(`not an IP §5.2 time: ${show(text)}`);
}

function compare(a: Instant, b: Instant): number {
  for (let i = 0; i < 6; i++) if (a[i] !== b[i]) return a[i]! - b[i]!;
  return 0;
}

/** A challenge made to a ruling (SH §16.1): its time and its decision's time (null for none). */
export interface StandardHistoryChallenge {
  readonly at: string;
  readonly decided_at: string | null;
}

/**
 * What SH §16.1 reads of a ruling to give its finality as of a card's time:
 * whether it is marked final, its challenge_by (null for none) and the
 * challenges made to it.
 */
export interface StandardHistoryRuling {
  readonly final: boolean;
  readonly challenge_by: string | null;
  readonly challenges: readonly StandardHistoryChallenge[];
}

/**
 * SH §16.1: "provisional" or "final" for a ruling as of `at`. Every time is
 * read, so a malformed one throws whatever the ruling's mark.
 */
export function standardHistoryFinality(
  ruling: StandardHistoryRuling,
  at: string,
): "provisional" | "final" {
  const t = time(at);
  const by = ruling.challenge_by === null ? null : time(ruling.challenge_by);
  let open = false;
  for (const c of ruling.challenges) {
    const made = time(c.at);
    const decided =
      c.decided_at !== null && compare(time(c.decided_at), t) <= 0;
    // A challenge made in time and not decided as of t keeps the ruling provisional.
    if (
      by !== null &&
      compare(made, by) <= 0 &&
      compare(made, t) <= 0 &&
      !decided
    )
      open = true;
  }
  if (!ruling.final) return "provisional";
  if (by === null) return "final";
  return compare(t, by) <= 0 || open ? "provisional" : "final";
}

/**
 * SH §5.1: the same time of day and day of the month, `months` calendar
 * months earlier, clamped to the last day of a shorter month; null when that
 * is before year 1, so every deal is after the start.
 */
function windowStart(anchor: Instant, months: number): Instant | null {
  const total = anchor[0] * 12 + (anchor[1] - 1) - months;
  const year = Math.floor(total / 12);
  if (year < 1) return null;
  const month = total - year * 12 + 1;
  const day = Math.min(anchor[2], monthDays(year, month));
  return [year, month, day, anchor[3], anchor[4], anchor[5]];
}

type Window = { readonly all: true } | { readonly months: number };

function inWindow(agreedAt: Instant, window: Window, anchor: Instant): boolean {
  if (compare(agreedAt, anchor) > 0) return false;
  if ("all" in window) return true;
  const start = windowStart(anchor, window.months);
  return start === null || compare(agreedAt, start) >= 0;
}

function windowForm(w: unknown): boolean {
  if (!isObj(w)) return false;
  if (sameKeys(w, ["all"])) return w.all === true;
  return (
    sameKeys(w, ["months"]) && isNumber(w.months) && numberOf(w.months) >= 1
  );
}

/** A policy's window: a card's window form, with a whole number of months. */
function policyWindow(w: unknown): boolean {
  if (!windowForm(w)) return false;
  const o = w as Obj;
  if (has(o, "all")) return true;
  const months = numberOf(o.months as number | JsonNumber);
  return Number.isInteger(months) && months <= MAX_COUNT;
}

/** A window with its month count as an integer (3.0 is 3, as JCS writes it). */
function whole(w: Obj): Window {
  return has(w, "all")
    ? { all: true }
    : { months: Math.trunc(numberOf(w.months as number | JsonNumber)) };
}

// ---- deal entries -------------------------------------------------------------

/** SH §5.3: digits(value) - assetScale - 1; null for a zero amount. */
function decade(amount: Obj): number | null {
  const value = get(amount, "value");
  const scale = get(amount, "assetScale");
  if (typeof value !== "string" || !VALUE.test(value))
    inputError(`amount value is not an exact integer string: ${show(value)}`);
  if (
    !isIntegerNumber(scale) ||
    numberOf(scale as number | JsonNumber) < 0 ||
    numberOf(scale as number | JsonNumber) > 255
  )
    inputError(`amount assetScale out of range: ${show(scale)}`);
  return value === "0"
    ? null
    : value.length - numberOf(scale as number | JsonNumber) - 1;
}

const ENTRY_MEMBERS = [
  "deal",
  "agreed_at",
  "counterparty_class",
  "role",
  "amount",
  "rows",
  "happened",
  "disputes",
];
const ROW_MEMBERS = ["owed_by", "status", "value", "remedy", "local"];
const ROW_MEMBERS_6 = [...ROW_MEMBERS, "kind", "stated_by"];

/**
 * SH §11.2: a row result, with `value` and `remedy` exactly where its status
 * carries them; under /6 (SH §15.2) also its `kind` and `stated_by`.
 */
function checkRow(ref: string, row: unknown, derivation: string): void {
  const six = KINDED.includes(derivation);
  const members = six ? ROW_MEMBERS_6 : ROW_MEMBERS;
  if (!isObj(row) || !Object.keys(row).every((k) => members.includes(k)))
    inputError(`deal ${ref}: malformed row result ${show(row)}`);
  const status = get(row, "status");
  if (six) {
    const statedBy = get(row, "stated_by");
    if (
      !oneOf(get(row, "kind"), ROW_KINDS) ||
      !oneOf(statedBy, STATED_BY) ||
      !oneOf(
        statedBy,
        typeof status === "string" && has(STATED_BY_STATUS, status)
          ? STATED_BY_STATUS[status]!
          : STATED_BY,
      )
    )
      inputError(`deal ${ref}: row kind or stated_by ${show(row)}`);
  }
  if (!oneOf(get(row, "owed_by"), OWED_BY) || !oneOf(status, ROW_STATUSES))
    inputError(`deal ${ref}: malformed row result ${show(row)}`);
  if (
    has(row, "value") !== oneOf(status, VALUED) ||
    (has(row, "value") && !oneOf(row.value, ROW_VALUES))
  )
    inputError(`deal ${ref}: row value ${show(row)}`);
  const unmet =
    oneOf(status, UNMET_STATUSES) && get(row, "value") === "not_met";
  const allowed = status === "ruled" ? REMEDIES : unmet ? UNRULED_REMEDIES : [];
  if (
    has(row, "remedy") !== allowed.length > 0 ||
    (has(row, "remedy") && !oneOf(row.remedy, allowed))
  )
    inputError(`deal ${ref}: row remedy ${show(row)}`);
  if (has(row, "local") && row.local !== true)
    inputError(`deal ${ref}: row local ${show(row)}`);
}

/**
 * The deal entry's form (SH §5.2; under /3, §11.2; under /4 to /8, §12). A
 * malformed entry is the caller's error, never a count. `amount` may be
 * absent except under /1.
 */
function checkEntry(deal: unknown, derivation: string): asserts deal is Obj {
  if (!isObj(deal)) inputError("a deal entry is not an object");
  const ref = get(deal, "deal");
  if (typeof ref !== "string" || ref === "")
    inputError("deal entry without a deal reference");
  const shelf = SHELF.includes(derivation);
  const extra =
    derivation === STANDARD_HISTORY_3 ? "left_out" : "no_witness_time";
  const six = KINDED.includes(derivation);
  if (
    shelf &&
    !Object.keys(deal).every(
      (k) =>
        ENTRY_MEMBERS.includes(k) ||
        k === extra ||
        (six && k === "returns") ||
        (derivation === STANDARD_HISTORY_8 && k === "forums"),
    )
  )
    inputError(`deal ${ref}: a member a ${derivation} entry does not have`);
  time(get(deal, "agreed_at"));
  if (
    has(deal, "counterparty_class") &&
    !oneOf(deal.counterparty_class, COUNTERPARTY_CLASSES)
  )
    inputError(`unknown counterparty_class: ${show(deal.counterparty_class)}`);
  const checks: [string, readonly string[]][] = [
    ["role", ROLES],
    ["happened", HAPPENED],
  ];
  if (!shelf) checks.push(["outcome", OUTCOMES]);
  for (const [member, values] of checks)
    if (!oneOf(get(deal, member), values))
      inputError(`deal ${ref}: ${member} ${show(get(deal, member))}`);
  if (shelf) {
    if (has(deal, "left_out") && !oneOf(deal.left_out, LEFT_OUT))
      inputError(`deal ${ref}: left_out ${show(deal.left_out)}`);
    if (has(deal, "no_witness_time") && deal.no_witness_time !== true)
      inputError(`deal ${ref}: no_witness_time ${show(deal.no_witness_time)}`);
    const rows = get(deal, "rows");
    if (!Array.isArray(rows) || rows.length === 0)
      inputError(`deal ${ref}: rows is not a non-empty array`);
    for (const row of rows) checkRow(ref, row, derivation);
  }
  if (has(deal, "amount") || derivation === STANDARD_HISTORY_1) {
    const amount = get(deal, "amount");
    const code = isObj(amount) ? get(amount, "assetCode") : undefined;
    if (typeof code !== "string" || !CURRENCY.test(code))
      inputError(`deal ${ref}: amount without an SR assetCode`);
    decade(amount as Obj);
  }
  const disputes = get(deal, "disputes");
  if (!Array.isArray(disputes))
    inputError(`deal ${ref}: disputes is not an array`);
  for (const d of disputes)
    if (
      !isObj(d) ||
      !oneOf(get(d, "side"), SIDES) ||
      !oneOf(get(d, "outcome"), DISPUTE_OUTCOMES) ||
      !oneOf(get(d, "forum"), FORUMS)
    )
      inputError(`deal ${ref}: malformed dispute ${show(d)}`);
  if (FINALITIED.includes(derivation))
    // SH §16.2: finality is none exactly for an open or withdrawn dispute.
    for (const d of disputes as Obj[]) {
      const outcome = get(d, "outcome");
      if (
        !oneOf(get(d, "finality"), FINALITIES) ||
        (d.finality === "none") !==
          (outcome === "open" || outcome === "withdrawn")
      )
        inputError(`deal ${ref}: dispute finality ${show(d)}`);
    }
  if (derivation === STANDARD_HISTORY_8) {
    // SH §17.1: every /8 dispute states its answer, withdrawn exactly for a
    // dispute withdrawn within its window, and a withdrawn dispute never
    // waits for one.
    for (const d of disputes as Obj[]) {
      const answer = get(d, "answer");
      if (
        !oneOf(answer, ANSWERS) ||
        (answer === "withdrawn" && d.outcome !== "withdrawn") ||
        (answer === "waiting" && d.outcome === "withdrawn")
      )
        inputError(`deal ${ref}: dispute answer ${show(d)}`);
    }
    // SH §17.2: the forum classes the agreement names, sorted, each once.
    const forums = get(deal, "forums");
    if (!Array.isArray(forums))
      inputError(`deal ${ref}: forums is not an array`);
    forums.forEach((f: unknown, i: number) => {
      if (!oneOf(f, FORUMS))
        inputError(`deal ${ref}: forums names ${show(f)}, not a forum class`);
      if (i > 0 && (forums[i - 1] as string) >= (f as string))
        inputError(`deal ${ref}: forums is not sorted with each class once`);
    });
  }
  if (six) {
    for (const d of disputes as Obj[])
      if (!oneOf(get(d, "row_kind"), ROW_KINDS))
        inputError(`deal ${ref}: dispute row_kind ${show(d)}`);
    const returns = get(deal, "returns");
    if (!Array.isArray(returns))
      inputError(`deal ${ref}: returns is not an array`);
    for (const x of returns) {
      if (
        !isObj(x) ||
        !sameKeys(x, RETURN_MEMBERS) ||
        !oneOf(x.recorded_by, RETURN_SIDES) ||
        !oneOf(x.condition, RETURN_CONDITIONS)
      )
        inputError(`deal ${ref}: malformed return result ${show(x)}`);
      // SH §15.2: a return one side recorded alone states one condition.
      if (x.condition === "differs" && x.recorded_by !== "both")
        inputError(`deal ${ref}: a return recorded by one side cannot differ`);
      if (x.at !== null) time(x.at);
    }
  }
}

type Row = Obj & {
  owed_by: string;
  status: string;
  value?: string;
  remedy?: string;
  stated_by?: string;
  kind?: string;
};

/**
 * SH §11.3, §11.4: a counted shelf deal's outcome, and for a did_not_hold deal
 * whether the holder did not honour a ruling or remedied its unmet rows.
 */
function outcome(
  rows: readonly Row[],
): [string, "not_honoured" | "remedied" | null] {
  const own = rows.filter((r) => r.owed_by === "holder");
  if (own.some((r) => r.status === "ruled" && r.remedy === "not_honoured"))
    return ["did_not_hold", "not_honoured"];
  const unmet = own.filter(
    (r) =>
      (UNMET_STATUSES.includes(r.status) || r.status === "ruled") &&
      r.value === "not_met",
  );
  const failed: [string, "remedied" | null] = [
    "did_not_hold",
    unmet.every((r) => r.remedy === "made") ? "remedied" : null,
  ];
  // A final unmet row comes before the rows still open, so a dispute cannot hide it.
  if (unmet.some((r) => r.status !== "agreed_so_far")) return failed;
  if (
    rows.some(
      (r) =>
        ["in_disagreement", "in_dispute", "no_statement"].includes(r.status) ||
        (r.status === "waiting" && r.value === "not_met"),
    )
  )
    return ["undecided", null];
  if (unmet.length > 0) return failed;
  // A row not reached comes after did_not_hold, so it cannot hide an unmet row.
  if (
    rows.some((r) =>
      ["not_reached", "not_due", "waiting", "agreed_so_far"].includes(r.status),
    )
  )
    return ["undecided", null];
  return ["held", null];
}

/** Whether the token counts an in-window deal (SH §5.3, §11.2, §12, §14, §15). */
function counted(deal: Obj, derivation: string): boolean {
  const shop = get(deal, "counterparty_class") === NOT_COUNTED;
  return !(
    (shop && !COUNTS_ALL.includes(derivation)) ||
    (derivation === STANDARD_HISTORY_3 && has(deal, "left_out"))
  );
}

type Tally = Record<string, number>;
const zero = (parts: readonly string[]): Tally =>
  Object.fromEntries([["of", 0], ...parts.map((p) => [p, 0])]);

/** SH §15.3: the class of a delivery row the holder owed as a seller. */
function deliveryClass(row: Row): string {
  if (row.value === "met" && ["agreed", "agreed_so_far"].includes(row.status))
    return "confirmed_by_buyer";
  if (
    row.value === "met" &&
    ["waiting", "uncontested"].includes(row.status) &&
    row.stated_by === "holder"
  )
    return "seller_only";
  return "other";
}

/**
 * SH §15.3 `returns`: a bought deal's return results whose own time is in the
 * window, whatever the deal's agreed_at; a return with no time is in the
 * window (SH §11.1).
 */
function countReturns(
  t: Tally,
  returns: readonly Obj[],
  window: Window,
  anchor: Instant,
): void {
  for (const x of returns) {
    if (x.at !== null && !inWindow(time(x.at), window, anchor)) continue;
    t.of! += 1;
    if (x.recorded_by === "both") {
      t.both! += 1;
      if (x.condition === "used") t.used_both! += 1;
      if (x.condition === "differs") t.condition_differs! += 1;
    } else t[`${x.recorded_by as string}_only`]! += 1;
  }
}

/** The tallies SH §5 derives from the deal entries, for the token's card. */
function counts(
  deals: unknown,
  window: Window,
  anchor: Instant,
  derivation: string,
): Record<string, unknown> {
  if (!Array.isArray(deals)) inputError("the deal entries are not an array");
  const t: Record<string, Tally> = {};
  for (const [name, parts] of tallies(derivation)) t[name] = zero(parts);
  if (derivation !== STANDARD_HISTORY_1) t.unpriced = zero(OUTCOMES);
  const bands = new Map<
    string,
    Tally & { currency?: unknown; decade?: unknown }
  >();
  const bandKeys = new Map<string, readonly [string, number | null]>();
  const disputes: Record<
    string,
    { of: number; by_outcome: Tally; by_forum: Tally }
  > = {};
  for (const side of SIDES)
    disputes[side] = {
      of: 0,
      by_outcome: zero(disputeOutcomesOf(derivation)),
      by_forum: zero(FORUMS),
    };
  for (const deal of deals) {
    checkEntry(deal, derivation);
    // SH §15.3: a return counts by its own time, so a deal agreed before the
    // window is read for its returns too.
    if (KINDED.includes(derivation) && deal.role === "bought")
      countReturns(t.returns!, deal.returns as Obj[], window, anchor);
    if (!inWindow(time(deal.agreed_at), window, anchor)) continue;
    t.in_window!.of! += 1;
    if (!counted(deal, derivation)) {
      t.in_window!.not_counted! += 1;
      if (derivation === STANDARD_HISTORY_3) {
        const reason =
          get(deal, "counterparty_class") === NOT_COUNTED
            ? "shop_preauth"
            : "no_witness_time";
        t.not_counted!.of! += 1;
        t.not_counted![reason]! += 1;
      }
      continue;
    }
    t.in_window!.counted! += 1;
    t.class_missing!.of! += 1;
    if (!has(deal, "counterparty_class")) t.class_missing!.count! += 1;
    if (COUNTS_ALL.includes(derivation)) {
      t.shop_preauth!.of! += 1;
      if (get(deal, "counterparty_class") === NOT_COUNTED)
        t.shop_preauth!.count! += 1;
    }
    if (KINDED.includes(derivation)) {
      for (const row of deal.rows as Row[]) {
        t.kind_not_stated!.of! += 1;
        if (row.kind === "not_stated") t.kind_not_stated!.count! += 1;
        if (
          deal.role === "provided" &&
          row.owed_by === "holder" &&
          row.kind === "delivery"
        ) {
          t.deliveries!.of! += 1;
          t.deliveries![deliveryClass(row)]! += 1;
        }
      }
      for (const d of deal.disputes as Obj[])
        if (d.side === "raised" && d.row_kind === "condition") {
          t.condition_claims!.of! += 1;
          // SH §16.3: a loss still provisional is not yet a loss.
          if (
            d.outcome === "against" &&
            (!FINALITIED.includes(derivation) || d.finality === "final")
          )
            t.condition_claims!.lost! += 1;
        }
    }
    if (derivation === STANDARD_HISTORY_8 && deal.role === "provided") {
      // SH §17.3: the seller tallies, over the deals the holder provided.
      const forums = deal.forums as string[];
      t.agreed_forums!.of! += 1;
      if (forums.length === 0) t.agreed_forums!.none! += 1;
      for (const f of forums) t.agreed_forums![f]! += 1;
      for (const d of deal.disputes as Obj[])
        if (d.side === "received") {
          t.unanswered!.of! += 1;
          if (d.answer === "unanswered") t.unanswered!.count! += 1;
          else if (d.answer === "waiting") t.unanswered!.waiting! += 1;
        }
    }
    let result: string;
    if (SHELF.includes(derivation)) {
      const rows = deal.rows as Row[];
      const [r, detail] = outcome(rows);
      result = r;
      if (r === "did_not_hold")
        for (const name of ["remedied", "not_honoured"] as const) {
          t[name]!.of! += 1;
          if (detail === name) t[name]!.count! += 1;
        }
      t.local_times!.of! += 1;
      // SH §12: under /4 to /8 a deal with no witnessed time is in local_times whatever its rows say.
      if (
        rows.some((row) => get(row, "local") === true) ||
        deal.no_witness_time === true
      )
        t.local_times!.count! += 1;
    } else result = deal.outcome as string;
    for (const [name, value] of [
      ["outcomes", result],
      ["roles", deal.role as string],
      ["happened", deal.happened as string],
    ] as const) {
      t[name]!.of! += 1;
      t[name]![value]! += 1;
    }
    let band: Tally;
    if (!has(deal, "amount")) {
      // SH §5.3: an unpriced deal (/2 on) is in `unpriced` and in no band.
      band = t.unpriced!;
    } else {
      const amount = deal.amount as Obj;
      const key: [string, number | null] = [
        amount.assetCode as string,
        decade(amount),
      ];
      const id = `${key[0]}\u0000${String(key[1])}`;
      if (!bands.has(id)) {
        bands.set(id, zero(OUTCOMES));
        bandKeys.set(id, key);
      }
      band = bands.get(id)!;
    }
    band.of! += 1;
    band[result]! += 1;
    for (const d of deal.disputes as Obj[]) {
      const tally = disputes[d.side as string]!;
      tally.of += 1;
      tally.by_outcome.of! += 1;
      tally.by_outcome[
        FINALITIED.includes(derivation) && d.finality !== "none"
          ? `${d.outcome as string}_${d.finality as string}`
          : (d.outcome as string)
      ]! += 1;
      tally.by_forum.of! += 1;
      tally.by_forum[d.forum as string]! += 1;
    }
  }
  const sorted = [...bandKeys.entries()].sort(([, a], [, b]) =>
    compareBandKeys(a, b),
  );
  return {
    ...t,
    bands: sorted.map(([id, [currency, dec]]) => ({
      currency,
      decade: dec,
      ...bands.get(id)!,
    })),
    disputes,
  };
}

/** A band's decade: exact for an integer (a `JsonNumber` past 2^53 too), else its value. */
type Decade = number | bigint | null;

function decadeKey(v: number | JsonNumber): Decade {
  return v instanceof JsonNumber && INTEGER_SPELLING.test(v.raw)
    ? BigInt(v.raw)
    : numberOf(v);
}

/**
 * Python's exact order of an int and a float: JavaScript compares a bigint
 * and a number by their mathematical values, infinities included.
 */
function compareNumbers(a: number | bigint, b: number | bigint): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** SH §4: by currency (code point order), then decade, the zero-amount band (decade null) first. */
function compareBandKeys(
  a: readonly [string, Decade],
  b: readonly [string, Decade],
): number {
  if (a[0] !== b[0]) return a[0] < b[0] ? -1 : 1;
  if (a[1] === null || b[1] === null)
    return a[1] === b[1] ? 0 : a[1] === null ? -1 : 1;
  return compareNumbers(a[1], b[1]);
}

// ---- the card -----------------------------------------------------------------

/** SH §6 card_form: exactly the tally's parts, each a number, and optionally `of`. */
function tallyForm(t: unknown, parts: readonly string[]): boolean {
  if (!isObj(t)) return false;
  const keys = Object.keys(t);
  if (!parts.every((p) => has(t, p))) return false;
  if (!keys.every((k) => k === "of" || parts.includes(k))) return false;
  return keys.every((k) => isNumber(t[k]));
}

function cardForm(card: unknown, derivation: string): boolean {
  if (!isObj(card) || !sameKeys(card, MEMBERS[derivation]!)) return false;
  if (card.derivation !== derivation || !oneOf(card.holder_kind, HOLDER_KINDS))
    return false;
  if (card.controller_class !== CONTROLLER_CLASSES[card.holder_kind as string])
    return false;
  for (const member of ["anchor", "policy"]) {
    const v = card[member];
    if (typeof v !== "string" || !HEX64.test(v)) return false;
  }
  if (typeof card.since !== "string" || !MONTH.test(card.since)) return false;
  if (!windowForm(card.window)) return false;
  for (const [name, parts] of tallies(derivation))
    if (!tallyForm(card[name], parts)) return false;
  if (derivation !== STANDARD_HISTORY_1 && !tallyForm(card.unpriced, OUTCOMES))
    return false;
  if (SHELF.includes(derivation)) {
    const start = card.coverage_start;
    if (typeof start !== "string" || !MONTH.test(start) || start < card.since)
      return false;
  }
  const bands = card.bands;
  if (!Array.isArray(bands)) return false;
  const keys: [string, Decade][] = [];
  for (const band of bands) {
    if (!isObj(band) || !BAND_KEYS.every((k) => has(band, k))) return false;
    const currency = band.currency;
    if (typeof currency !== "string" || !CURRENCY.test(currency)) return false;
    const dec = band.decade;
    if (dec !== null && !isNumber(dec)) return false;
    const rest: Obj = {};
    for (const k of Object.keys(band))
      if (!BAND_KEYS.includes(k)) setMember(rest, k, band[k]);
    if (!tallyForm(rest, OUTCOMES)) return false;
    keys.push([currency, dec === null ? null : decadeKey(dec)]);
  }
  for (let i = 1; i < keys.length; i++)
    if (compareBandKeys(keys[i - 1]!, keys[i]!) >= 0) return false;
  const disputes = card.disputes;
  if (!isObj(disputes) || !sameKeys(disputes, SIDES)) return false;
  for (const side of SIDES) {
    const d = disputes[side];
    if (!isObj(d)) return false;
    if (!has(d, "by_outcome") || !has(d, "by_forum")) return false;
    if (
      !Object.keys(d).every((k) => ["of", "by_outcome", "by_forum"].includes(k))
    )
      return false;
    if (has(d, "of") && !isNumber(d.of)) return false;
    if (
      !tallyForm(d.by_outcome, disputeOutcomesOf(derivation)) ||
      !tallyForm(d.by_forum, FORUMS)
    )
      return false;
  }
  return true;
}

function* numbers(v: unknown): Generator<number | JsonNumber> {
  if (isNumber(v)) yield v;
  else if (Array.isArray(v)) for (const x of v) yield* numbers(x);
  else if (isObj(v)) for (const x of Object.values(v)) yield* numbers(x);
}

function integral(n: number | JsonNumber, low: number): boolean {
  const v = numberOf(n);
  return Number.isInteger(v) && low <= v && v <= MAX_COUNT;
}

/**
 * SH §6: every number an integer of at most 2^53 - 1 in magnitude, and 0 or
 * more except a band's decade. A card travels as JCS, which writes 75.0 as
 * 75, so the check is on the value, not on how it was written.
 */
function countsIntegral(card: unknown): boolean {
  const decades: unknown[] = [];
  let rest = card;
  if (isObj(card) && Array.isArray(card.bands)) {
    const bands = card.bands.map((band) => {
      if (!isObj(band) || !has(band, "decade")) return band;
      decades.push(band.decade);
      const copy: Obj = {};
      for (const k of Object.keys(band))
        if (k !== "decade") setMember(copy, k, band[k]);
      return copy;
    });
    rest = { ...card, bands };
  }
  for (const n of numbers(rest)) if (!integral(n, 0)) return false;
  for (const n of numbers(decades)) if (!integral(n, -MAX_COUNT)) return false;
  return true;
}

/** Exact sums over counts already checked integral (sums may pass 2^53). */
const big = (v: unknown): bigint => BigInt(numberOf(v as number | JsonNumber));

function partitions(t: Obj, parts: readonly string[]): boolean {
  return (
    has(t, "of") && parts.reduce((s, p) => s + big(t[p]), 0n) === big(t.of)
  );
}

/** SH §4 "Denominators" (§11.6 under /3 and /4, §14 under /5, §15 under /6), on a card whose form and counts PASS. */
function denominator(card: Obj, derivation: string): boolean {
  const tally = (name: string): Obj => card[name] as Obj;
  for (const [name, parts] of tallies(derivation)) {
    const t = tally(name);
    if (!has(t, "of")) return false;
    if (
      [
        "class_missing",
        "remedied",
        "not_honoured",
        "local_times",
        "shop_preauth",
        "kind_not_stated",
      ].includes(name)
    ) {
      if (big(t.count) > big(t.of)) return false;
    } else if (name === "returns") {
      // SH §15.3: three parts partition it; used_both and condition_differs are among both.
      if (
        !partitions(t, RETURN_PARTS.slice(0, 3)) ||
        big(t.used_both) + big(t.condition_differs) > big(t.both)
      )
        return false;
    } else if (name === "condition_claims") {
      if (big(t.lost) > big(t.of)) return false;
    } else if (name === "unanswered") {
      // SH §17.3: answered and withdrawn disputes are in neither part.
      if (big(t.count) + big(t.waiting) > big(t.of)) return false;
    } else if (name === "agreed_forums") {
      // SH §17.3: a deal names no forum or at least one class, and may name
      // several, so the classes do not partition `of`.
      const named = big(t.of) - big(t.none);
      if (named < 0n) return false;
      let sum = 0n;
      for (const f of FORUMS) {
        if (big(t[f]) > named) return false;
        sum += big(t[f]);
      }
      if (sum < named) return false;
    } else if (!partitions(t, parts)) return false;
  }
  const countedDeals = big(tally("in_window").counted);
  if (
    ["class_missing", "outcomes", "roles", "happened"].some(
      (name) => big(tally(name).of) !== countedDeals,
    )
  )
    return false;
  if (
    SHELF.includes(derivation) &&
    big(tally("local_times").of) !== countedDeals
  )
    return false;
  if (
    derivation === STANDARD_HISTORY_3 &&
    big(tally("not_counted").of) !== big(tally("in_window").not_counted)
  )
    return false;
  // SH §14: /5 and /6 count every deal in the window, so none is not counted, and a
  // deal with the class shop_preauth carries a class, so it is never in class_missing.
  if (
    COUNTS_ALL.includes(derivation) &&
    (big(tally("in_window").not_counted) !== 0n ||
      big(tally("shop_preauth").of) !== countedDeals ||
      big(tally("shop_preauth").count) + big(tally("class_missing").count) >
        countedDeals)
  )
    return false;
  const bands = card.bands as Obj[];
  for (const band of bands)
    if (!partitions(band, OUTCOMES) || big(band.of) < 1n) return false;
  // SH §4: from /2 on, the bands and `unpriced` together partition the outcomes.
  const priced = [...bands];
  if (has(card, "unpriced")) {
    if (!partitions(tally("unpriced"), OUTCOMES)) return false;
    priced.push(tally("unpriced"));
  }
  for (const o of ["of", ...OUTCOMES])
    if (
      priced.reduce((s, b) => s + big(b[o]), 0n) !== big(tally("outcomes")[o])
    )
      return false;
  if (SHELF.includes(derivation)) {
    // SH §11.4: a did_not_hold deal is in at most one of the two counts.
    const didNotHold = big(tally("outcomes").did_not_hold);
    if (
      ["remedied", "not_honoured"].some(
        (name) => big(tally(name).of) !== didNotHold,
      ) ||
      big(tally("remedied").count) + big(tally("not_honoured").count) >
        didNotHold
    )
      return false;
  }
  for (const side of SIDES) {
    const d = (card.disputes as Obj)[side] as Obj;
    if (!has(d, "of")) return false;
    const byOutcome = d.by_outcome as Obj;
    const byForum = d.by_forum as Obj;
    if (
      !partitions(byOutcome, disputeOutcomesOf(derivation)) ||
      !partitions(byForum, FORUMS)
    )
      return false;
    if (big(byOutcome.of) !== big(d.of) || big(byForum.of) !== big(d.of))
      return false;
  }
  // SH §15.3: a condition claim the holder raised is one of its raised
  // disputes. After the loop above, which fails a side with no `of`, so the
  // read below never meets a missing member.
  if (KINDED.includes(derivation)) {
    const raised = (card.disputes as Obj).raised as Obj;
    if (big(tally("condition_claims").of) > big(raised.of)) return false;
    // SH §16.3: a loss counted is a final one the raised disputes hold.
    if (
      FINALITIED.includes(derivation) &&
      big(tally("condition_claims").lost) >
        big((raised.by_outcome as Obj).against_final)
    )
      return false;
  }
  if (derivation === STANDARD_HISTORY_8) {
    // SH §17.3: agreed_forums counts the deals the holder provided, and
    // unanswered some of the disputes it received, none when it provided no
    // deal. The loop above has failed a received side with no `of`.
    const received = (card.disputes as Obj).received as Obj;
    const provided = big(tally("roles").provided);
    if (
      big(tally("agreed_forums").of) !== provided ||
      big(tally("unanswered").of) > big(received.of) ||
      (provided === 0n && big(tally("unanswered").of) !== 0n)
    )
      return false;
  }
  return true;
}

const status = (ok: boolean): StandardHistoryStatus => (ok ? "PASS" : "FAIL");

/**
 * The six card properties of SH §6, in order, for a card checked under the
 * request's token. A property that needs material the caller does not pass is
 * NOT_CHECKED, never PASS. A card nested deeper than the shared 128-level
 * limit reads as no card. Throws {@link StandardHistoryInputError} on a
 * malformed input, never on a malformed card.
 */
export function checkStandardHistoryCard(
  card: unknown,
  inputs: StandardHistoryCheckInputs = {},
): StandardHistoryProperties {
  const derivation = token(
    inputs.derivation === undefined ? STANDARD_HISTORY_1 : inputs.derivation,
  );
  const { policy, asOf, deals } = inputs;
  const parsed = !nestedTooDeep(card);
  const c: unknown = parsed ? card : null;
  const p = {} as StandardHistoryProperties;
  p.card_form = status(cardForm(c, derivation));
  p.counts_integral = status(parsed && countsIntegral(c));
  p.denominator =
    p.card_form === "PASS" && p.counts_integral === "PASS"
      ? status(denominator(c as Obj, derivation))
      : "NOT_CHECKED";
  if (policy === undefined || policy === null) {
    p.window_from_policy = "NOT_CHECKED";
  } else {
    if (!isObj(policy)) inputError("the policy is not an object");
    const window = get(policy, "window");
    if (!policyWindow(window))
      inputError(`not a policy window: ${show(window)}`);
    p.window_from_policy = status(
      isObj(c) &&
        windowForm(get(c, "window")) &&
        pyEqual(c.window, window) &&
        pyEqual(get(c, "policy"), get(policy, "digest")),
    );
  }
  if (asOf === undefined || asOf === null) {
    p.as_of = "NOT_CHECKED";
  } else {
    if (!isObj(asOf)) inputError("as_of is not an object");
    const first = get(asOf, "first_checkpoint_time");
    time(first);
    let ok =
      isObj(c) &&
      pyEqual(get(c, "anchor"), get(asOf, "anchor")) &&
      pyEqual(get(c, "since"), (first as string).slice(0, 7));
    if (SHELF.includes(derivation)) {
      const start = get(asOf, "coverage_start_time");
      time(start);
      const anchorTime = get(asOf, "anchor_time");
      time(anchorTime);
      // SH §11.1: the anchor is at or after the coverage start.
      ok =
        ok &&
        pyEqual(
          get(c as Obj, "coverage_start"),
          (start as string).slice(0, 7),
        ) &&
        (start as string) <= (anchorTime as string);
    }
    p.as_of = status(ok);
  }
  const ready =
    deals !== undefined &&
    deals !== null &&
    asOf !== undefined &&
    asOf !== null &&
    p.card_form === "PASS" &&
    p.counts_integral === "PASS" &&
    p.denominator === "PASS";
  if (!ready) {
    p.counts_recompute = "NOT_CHECKED";
  } else {
    const k = c as Obj;
    const derived = counts(
      deals,
      whole(k.window as Obj),
      time(get(asOf as Obj, "anchor_time")),
      derivation,
    );
    p.counts_recompute = status(
      Object.entries(derived).every(([key, v]) => pyEqual(k[key], v)),
    );
  }
  const ordered = {} as StandardHistoryProperties;
  for (const name of PROPERTIES) ordered[name] = p[name];
  return ordered;
}

/** SH §6: a standard card has no FAIL, and its form, counts and denominators PASS. */
export function isStandardHistoryCard(
  properties: Readonly<Record<string, string>>,
): boolean {
  return (
    PROPERTIES.every(
      (k) => properties[k] === "PASS" || properties[k] === "NOT_CHECKED",
    ) &&
    (["card_form", "counts_integral", "denominator"] as const).every(
      (k) => properties[k] === "PASS",
    )
  );
}

/**
 * Whether a deal entry has the form the token's recount reads (SH §5.2; under
 * /3, §11.2; under /4 to /8, §12). A page that lists a holder's entries
 * applies it before drawing one, since the recount runs only with the
 * material {@link checkStandardHistoryCard} needs. Throws
 * {@link StandardHistoryInputError} only for an unknown token.
 */
export function standardHistoryDealReadable(
  deal: unknown,
  derivation: string,
): boolean {
  const t = token(derivation);
  try {
    checkEntry(deal, t);
    return true;
  } catch (error) {
    if (error instanceof StandardHistoryInputError) return false;
    throw error;
  }
}

/**
 * Whether the token's card counts this deal entry: in the window (`{months}`
 * or `{all: true}`) that ends at `anchorTime`, and not left out (a shop
 * purchase before /5, a /3 entry with `left_out`). The rule the recount
 * applies to each entry. Throws {@link StandardHistoryInputError} for an
 * unknown token, a window that is not a whole-month policy window, a time
 * that is not an IP §5.2 time, or an entry that is not readable.
 */
export function standardHistoryDealCounted(
  deal: unknown,
  derivation: string,
  window: unknown,
  anchorTime: string,
): boolean {
  const t = token(derivation);
  if (!policyWindow(window)) inputError(`not a policy window: ${show(window)}`);
  const anchor = time(anchorTime);
  checkEntry(deal, t);
  return (
    inWindow(time(deal.agreed_at), whole(window as Obj), anchor) &&
    counted(deal, t)
  );
}
