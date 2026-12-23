import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  asOfDate,
  isCalendarDate,
  laterClaimIds,
  recomputeCounts,
  utcDateOf,
  validateEvidenceResult,
} from "../src/result-root.js";

// Spec/evidence-result-v0.md sections 4.2 (out_of_scope) and 4.3
// (applicability), read from the shared vectors every implementation checks.
type Obj = Record<string, unknown>;

function vector(name: string): Obj {
  return JSON.parse(
    readFileSync(
      new URL(`../../vectors/evidence-result/${name}.json`, import.meta.url),
      "utf8",
    ),
  ) as Obj;
}

const POSITIVES = [
  "pos-example-org-out-of-scope-result",
  "pos-example-org-out-of-scope-empty-result",
  "pos-example-org-close-switched-on-result",
  "pos-example-org-applicability-result",
  "pos-example-org-applicability-boundary-result",
  "pos-example-org-applicability-in-force-result",
  "pos-example-org-applicability-as-of-result",
  "pos-example-org-applicability-as-of-boundary-result",
  "pos-example-org-applicability-as-of-undated-result",
  "pos-example-org-reconcile-later-result",
  "pos-example-org-repeated-requirement-result",
  "pos-example-org-requirements-covered-result",
];

// Refused by the validator: the schema rules this mirror carries, and the
// cross-element rules of sections 4.2 and 4.3.
const REFUSED = [
  "neg-out-of-scope-without-switch",
  "neg-out-of-scope-bucket-absent",
  "neg-out-of-scope-bucket-without-switch",
  "neg-out-of-scope-with-gap",
  "neg-out-of-scope-not-applicable-carrier",
  "neg-satisfied-not-evaluable",
  "neg-not-applicable-verdict",
  "neg-out-of-scope-on-reconcile-claim",
  "neg-out-of-scope-listed-in-met",
  "neg-later-claim-in-bucket",
  "neg-switch-disagrees-in-row",
  "neg-applies-from-disagrees-in-row",
  "neg-generated-at-unparseable",
  "neg-applies-from-not-a-date",
  "neg-generated-at-impossible",
  "neg-generated-at-without-seconds",
  "neg-not-yet-in-force-without-later",
  "neg-as-of-ignored",
  "neg-as-of-after-generated-at",
  "neg-as-of-not-a-date",
  "neg-as-of-generated-at-unparseable",
  "neg-requirements-covered-duplicate",
  "neg-requirements-covered-omits-claimed",
  "neg-requirements-covered-unaccounted",
  // Schema patterns read as ECMA-262: `$` only at the end of the text, and
  // `\s` includes U+FEFF.
  "neg-digest-trailing-newline",
  "neg-applies-from-trailing-newline",
  "neg-as-of-trailing-newline",
  "neg-contract-ref-ecma-whitespace",
];

// Valid documents whose stated counts the claims do not bear out: the
// reader recomputes and marks them, as for every other headline number.
const MISCOUNTED: ReadonlyArray<readonly [string, string]> = [
  ["neg-later-claim-in-population", "evaluated_population"],
  ["neg-later-unknown-counted", "unknown_count"],
  ["neg-not-yet-in-force-absent", "not_yet_in_force"],
  ["neg-not-yet-in-force-wrong", "not_yet_in_force"],
];

describe("Result v0 sections 4.2 and 4.3", () => {
  it.each(POSITIVES)("%s validates and its counts stand", (name) => {
    const doc = vector(name);
    expect(validateEvidenceResult(doc)).toEqual([]);
    expect(recomputeCounts(doc).mismatches).toEqual([]);
  });

  it.each(REFUSED)("%s is refused", (name) => {
    expect(validateEvidenceResult(vector(name))).not.toEqual([]);
  });

  it.each(MISCOUNTED)(
    "%s validates, and its %s is a count mismatch",
    (name, field) => {
      const doc = vector(name);
      expect(validateEvidenceResult(doc)).toEqual([]);
      expect(recomputeCounts(doc).mismatches.map((m) => m.field)).toEqual([
        field,
      ]);
    },
  );

  it("counts later claims outside the population and the buckets", () => {
    const counts = recomputeCounts(
      vector("pos-example-org-applicability-result"),
    );
    expect(counts.coverage).toEqual({
      evaluatedPopulation: 2,
      excludedNotApplicable: 1,
      unknownCount: 0,
      notYetInForce: 3,
    });
    expect(counts.bucketCounts).toEqual({
      met: 1,
      notMet: 0,
      notEvaluable: 1,
      outOfScope: 0,
      failed: 0,
    });
  });

  it("counts a later claim that failed verification as failed", () => {
    const counts = recomputeCounts(
      vector("pos-example-org-applicability-result"),
      new Set(["claim-2"]),
    );
    expect(counts.bucketCounts.failed).toBe(1);
    expect(counts.coverage.notYetInForce).toBe(3);
  });

  it.each([
    [
      "neg-as-of-not-a-date",
      'applicability_as_of: "2026-02-30" is not a calendar date',
    ],
    [
      "neg-as-of-after-generated-at",
      "applicability_as_of: 2026-09-23 is after the UTC date of generated_at, 2026-09-22",
    ],
    [
      "neg-as-of-generated-at-unparseable",
      "generated_at: not an RFC 3339 date-time with an offset, and applicability_as_of is stated",
    ],
  ])("%s is refused by the as-of rule", (name, finding) => {
    expect(validateEvidenceResult(vector(name))).toContain(finding);
  });

  it("neg-as-of-not-a-string is refused by the as-of rule", () => {
    expect(validateEvidenceResult(vector("neg-as-of-not-a-string"))).toContain(
      "applicability_as_of: not a string",
    );
  });

  it("refuses a non-string applicability_as_of without throwing", () => {
    const circular: Record<string, unknown> = {};
    circular.self = circular;
    for (const stated of [1n, circular, 20260301, null]) {
      const doc = {
        ...vector("pos-example-org-applicability-as-of-boundary-result"),
        applicability_as_of: stated,
      };
      expect(validateEvidenceResult(doc)).toContain(
        "applicability_as_of: not a string",
      );
    }
  });

  it("judges in force as of applicability_as_of when it is stated", () => {
    const doc = vector("pos-example-org-applicability-as-of-result");
    expect(asOfDate(doc)).toBe("2026-03-01");
    expect([...laterClaimIds(doc)]).toEqual(["claim-2"]);
    expect(recomputeCounts(doc).coverage.notYetInForce).toBe(1);
    const { applicability_as_of: _stated, ...withoutAsOf } = doc;
    expect(asOfDate(withoutAsOf)).toBe("2026-09-22");
    expect([...laterClaimIds(withoutAsOf)]).toEqual([]);
    expect(validateEvidenceResult(withoutAsOf)).not.toEqual([]);
  });

  it("judges in force by the UTC date of generated_at", () => {
    const doc = vector("pos-example-org-applicability-boundary-result");
    expect(utcDateOf(doc.generated_at)).toBe("2026-09-23");
    expect([...laterClaimIds(doc)]).toEqual(["claim-2"]);
    expect(utcDateOf("2026-09-22")).toBeUndefined();
    expect(utcDateOf("2026-09-22T00:00:00")).toBeUndefined();
    expect(isCalendarDate("2024-02-29")).toBe(true);
    expect(isCalendarDate("2027-02-30")).toBe(false);
    expect(isCalendarDate("2027-13-01")).toBe(false);
    expect(isCalendarDate("0099-01-01")).toBe(true);
    expect(isCalendarDate("0000-01-01")).toBe(false);
    expect(utcDateOf("2026-02-30T00:00:00Z")).toBeUndefined();
    expect(utcDateOf("2026-09-22T24:00:00Z")).toBeUndefined();
    expect(utcDateOf("2026-09-22T10:00+00:00")).toBeUndefined();
    expect(utcDateOf("2026-09-22X00:00:00+00:00")).toBeUndefined();
    expect(utcDateOf("2026-09-22T00:00:00+00:00:30")).toBeUndefined();
    expect(utcDateOf("2026-09-22t23:30:00-05:00")).toBe("2026-09-23");
    expect(utcDateOf("2026-09-22T00:30:00+01:00")).toBe("2026-09-21");
    expect(
      utcDateOf("\u0662\u0660\u0662\u0666-09-22T00:00:00Z"),
    ).toBeUndefined();
    expect(utcDateOf("0001-01-01T00:00:00+01:00")).toBeUndefined();
    expect(utcDateOf("9999-12-31T23:00:00-05:00")).toBeUndefined();
    expect(isCalendarDate("\u0662\u0660\u0662\u0666-09-22")).toBe(false);
  });
});
