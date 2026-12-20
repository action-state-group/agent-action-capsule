// standard_history/7 (SH §16), as go/standardhistory/standardhistory7_test.go
// reads it. go/standardhistory/testdata/finality-7.json and
// provisional-final-card.json are copied from evidencebook
// testdata/standard-history-v0 (finality-7.json, and the card of the case
// provisional-and-final-card-only in vectors-7.json) at evidencebook 962129bce.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  checkStandardHistoryCard,
  standardHistoryFinality,
  STANDARD_HISTORY_6,
  STANDARD_HISTORY_7,
} from "../src/standard-history-reader.js";

type Obj = Record<string, any>;
const data = (name: string): string =>
  readFileSync(
    resolve(process.cwd(), "..", "go", "standardhistory", "testdata", name),
    "utf8",
  );

describe("standard_history/7 finality (SH §16.1)", () => {
  const set = JSON.parse(data("finality-7.json")) as {
    cases: { id: string; inputs: Obj; expected: string }[];
  };
  for (const c of set.cases)
    it(c.id, () => {
      expect(standardHistoryFinality(c.inputs.ruling, c.inputs.at)).toBe(
        c.expected,
      );
    });
  it("reads every time, so a malformed one throws", () => {
    expect(() =>
      standardHistoryFinality(
        { final: false, challenge_by: "not a time", challenges: [] },
        "2026-10-10T12:00:00Z",
      ),
    ).toThrow();
    expect(() =>
      standardHistoryFinality(
        {
          final: false,
          challenge_by: null,
          challenges: [{ at: "not a time", decided_at: null }],
        },
        "2026-10-10T12:00:00Z",
      ),
    ).toThrow();
  });
});

describe("standard_history/7 card", () => {
  const check = (
    edit: (card: Obj) => void,
    derivation: string = STANDARD_HISTORY_7,
  ) => {
    const card = JSON.parse(data("provisional-final-card.json")) as Obj;
    edit(card);
    return checkStandardHistoryCard(card, { derivation: derivation as any });
  };
  const raised = (c: Obj) => c.disputes.raised as Obj;
  const cases: [string, (c: Obj) => void, string, string, string][] = [
    ["intact card form", () => {}, STANDARD_HISTORY_7, "card_form", "PASS"],
    [
      "intact card denominator",
      () => {},
      STANDARD_HISTORY_7,
      "denominator",
      "PASS",
    ],
    [
      "by_outcome parts do not add up to of",
      (c) => {
        raised(c).by_outcome.for_final = 2;
      },
      STANDARD_HISTORY_7,
      "denominator",
      "FAIL",
    ],
    // SH §16.3: lost is at most against_final; the card has no final loss.
    [
      "lost above against_final",
      (c) => {
        c.condition_claims.lost = 1;
      },
      STANDARD_HISTORY_7,
      "denominator",
      "FAIL",
    ],
    [
      "a /6 by_outcome in a /7 card",
      (c) => {
        raised(c).by_outcome = {
          of: 4,
          open: 2,
          for: 1,
          against: 1,
          split: 0,
          no_finding: 0,
          withdrawn: 0,
        };
      },
      STANDARD_HISTORY_7,
      "card_form",
      "FAIL",
    ],
    [
      "a /7 card for a /6 request",
      () => {},
      STANDARD_HISTORY_6,
      "card_form",
      "FAIL",
    ],
  ];
  for (const [name, edit, token, prop, want] of cases)
    it(name, () => {
      expect(check(edit, token)[prop as "card_form"]).toBe(want);
    });
  it("a /6 card for a /7 request fails card_form", () => {
    const card = JSON.parse(data("counts-by-kind-card.json")) as Obj;
    expect(
      checkStandardHistoryCard(card, { derivation: STANDARD_HISTORY_7 })
        .card_form,
    ).toBe("FAIL");
  });
});
