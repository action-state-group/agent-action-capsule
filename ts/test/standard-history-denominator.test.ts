// The standard_history/6 card of the evidencebook corpus case counts-by-kind
// (testdata/standard-history-v0/vectors-6.json), checked under /6 from the
// card alone, as go/standardhistory/standardhistory_test.go does. AAC #1009: a
// card whose disputes.raised has no `of` is a denominator FAIL, not a
// TypeError.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  checkStandardHistoryCard,
  STANDARD_HISTORY_6,
} from "../src/standard-history-reader.js";

type Obj = Record<string, any>;
const CARD = readFileSync(
  resolve(
    process.cwd(),
    "..",
    "go",
    "standardhistory",
    "testdata",
    "counts-by-kind-card.json",
  ),
  "utf8",
);

const check = (edit: (card: Obj) => void) => {
  const card = JSON.parse(CARD) as Obj;
  edit(card);
  return checkStandardHistoryCard(card, { derivation: STANDARD_HISTORY_6 });
};

describe("standard_history/6 denominator", () => {
  const cases: [string, (card: Obj) => void, string][] = [
    ["intact card", () => {}, "PASS"],
    [
      "disputes.raised.of missing",
      (c) => {
        delete c.disputes.raised.of;
      },
      "FAIL",
    ],
    // Only the SH §15.3 comparison rejects this: 5 condition claims against
    // 4 raised disputes.
    [
      "condition_claims.of above disputes.raised.of",
      (c) => {
        c.condition_claims.of = 5;
      },
      "FAIL",
    ],
  ];
  for (const [name, edit, want] of cases)
    it(name, () => {
      const p = check(edit);
      expect(p.card_form).toBe("PASS");
      expect(p.counts_integral).toBe("PASS");
      expect(p.denominator).toBe(want);
    });
});
