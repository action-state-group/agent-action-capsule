// standard_history/8 (SH §17), as go/standardhistory/standardhistory8_test.go
// reads it. go/standardhistory/testdata/vectors-8.json is copied unchanged
// from evidencebook testdata/standard-history-v0 at evidencebook 4101ee563.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  checkStandardHistoryCard,
  standardHistoryDealCounted,
  standardHistoryDealReadable,
  STANDARD_HISTORY_7,
  STANDARD_HISTORY_8,
  StandardHistoryInputError,
} from "../src/standard-history-reader.js";

type Obj = Record<string, any>;
const data = (name: string): string =>
  readFileSync(
    resolve(process.cwd(), "..", "go", "standardhistory", "testdata", name),
    "utf8",
  );

/** The inputs of the named case of vectors-8.json, freshly parsed. */
const inputs = (id: string): Obj =>
  ((JSON.parse(data("vectors-8.json")) as Obj).cases as Obj[]).find(
    (c) => c.id === id,
  )!.inputs as Obj;
const dealNamed = (deals: Obj[], name: string): Obj =>
  deals.find((d) => d.deal === name)!;

describe("standard_history/8 vectors", () => {
  const set = JSON.parse(data("vectors-8.json")) as Obj;
  it("holds every case", () => {
    expect(set.cases).toHaveLength(set.count);
    expect(set.count).toBe(29);
  });
  for (const c of set.cases as Obj[])
    it(c.id, () => {
      const i = c.inputs as Obj;
      const got = checkStandardHistoryCard(i.card, {
        derivation: i.derivation,
        ...(i.policy === undefined ? {} : { policy: i.policy }),
        ...(i.as_of === undefined ? {} : { asOf: i.as_of }),
        ...(i.deals === undefined ? {} : { deals: i.deals }),
      });
      expect(got).toEqual(c.expected.properties);
    });
});

// The seller-tallies card alone (no deals): the /7 rule /8 inherits and the
// members /8 adds (SH §16.3, §17.3).
describe("standard_history/8 card", () => {
  const check = (
    edit: (card: Obj) => void,
    derivation: string = STANDARD_HISTORY_8,
  ) => {
    const card = inputs("seller-tallies").card as Obj;
    edit(card);
    return checkStandardHistoryCard(card, { derivation: derivation as any });
  };
  const cases: [string, (c: Obj) => void, string, string, string][] = [
    ["intact card form", () => {}, STANDARD_HISTORY_8, "card_form", "PASS"],
    [
      "intact card denominator",
      () => {},
      STANDARD_HISTORY_8,
      "denominator",
      "PASS",
    ],
    // SH §16.3, inherited: lost is at most against_final, which is 0 here.
    [
      "lost above against_final",
      (c) => {
        c.condition_claims.lost = 1;
      },
      STANDARD_HISTORY_8,
      "denominator",
      "FAIL",
    ],
    // The card is counts only: a ruling's record digest is no member of it.
    [
      "a ruling digest on the card",
      (c) => {
        c.ruling_digest =
          "6b267a98d3c4e5f60718293a4b5c6d7e8f9011223344556677889900aabbccdd";
      },
      STANDARD_HISTORY_8,
      "card_form",
      "FAIL",
    ],
    [
      "a digest inside unanswered",
      (c) => {
        c.unanswered.digest = "6b267a98";
      },
      STANDARD_HISTORY_8,
      "card_form",
      "FAIL",
    ],
    [
      "unanswered without waiting",
      (c) => {
        delete c.unanswered.waiting;
      },
      STANDARD_HISTORY_8,
      "card_form",
      "FAIL",
    ],
    [
      "agreed_forums with a forum id",
      (c) => {
        c.agreed_forums["forum-7f3a"] = 1;
      },
      STANDARD_HISTORY_8,
      "card_form",
      "FAIL",
    ],
    [
      "agreed_forums missing",
      (c) => {
        delete c.agreed_forums;
      },
      STANDARD_HISTORY_8,
      "card_form",
      "FAIL",
    ],
    [
      "a /8 card for a /7 request",
      () => {},
      STANDARD_HISTORY_7,
      "card_form",
      "FAIL",
    ],
  ];
  for (const [name, edit, token, prop, want] of cases)
    it(name, () => {
      expect(check(edit, token)[prop as "card_form"]).toBe(want);
    });
});

// SH §17.1, §17.2: a malformed /8 entry is the caller's error, never a
// count, as Go's TestV8EntryErrors (ported from evidencebook's) reads it.
describe("standard_history/8 entries", () => {
  const recheck = (
    id: string,
    edit: (deals: Obj[]) => void,
    derivation: string = STANDARD_HISTORY_8,
  ) => {
    const c = inputs(id);
    edit(c.deals as Obj[]);
    return checkStandardHistoryCard(c.card, {
      derivation: derivation as any,
      policy: c.policy,
      asOf: c.as_of,
      deals: c.deals,
    });
  };
  const forumsOf =
    (name: string, v: unknown, drop = false) =>
    (deals: Obj[]) => {
      const d = dealNamed(deals, name);
      if (drop) delete d.forums;
      else d.forums = v;
    };
  const answerOf =
    (v: unknown, drop = false) =>
    (deals: Obj[]) => {
      const x = dealNamed(deals, "deal-308").disputes[0] as Obj;
      if (drop) delete x.answer;
      else x.answer = v;
    };
  it("intact deals recount to the card", () => {
    for (const v of Object.values(recheck("seller-tallies", () => {})))
      expect(v).toBe("PASS");
  });
  const bad: [string, (deals: Obj[]) => void][] = [
    ["forums unsorted", forumsOf("deal-305", ["external", "auto"])],
    ["forums repeated", forumsOf("deal-305", ["auto", "auto"])],
    ["forums a forum id", forumsOf("deal-306", ["forum-7f3a"])],
    ["forums not an array", forumsOf("deal-306", "rail")],
    ["forums null", forumsOf("deal-306", null)],
    ["forums missing", forumsOf("deal-306", undefined, true)],
    ["answer missing", answerOf(undefined, true)],
    ["answer unknown", answerOf("late")],
    ["answer a boolean", answerOf(true)],
    ["answer null", answerOf(null)],
    [
      "answer under another case",
      (deals) => {
        const x = dealNamed(deals, "deal-308").disputes[0] as Obj;
        delete x.answer;
        x.ANSWER = "answered";
      },
    ],
    ["withdrawn for a dispute not withdrawn", answerOf("withdrawn")],
  ];
  for (const [name, edit] of bad)
    it(`input error: ${name}`, () => {
      expect(() => recheck("seller-tallies", edit)).toThrow(
        StandardHistoryInputError,
      );
    });
  it("input error: a withdrawn dispute waiting", () => {
    for (const v of Object.values(recheck("withdrawn-within-window", () => {})))
      expect(v).toBe("PASS");
    const c = inputs("withdrawn-within-window");
    const xs = (dealNamed(c.deals, "deal-308").disputes as Obj[]).filter(
      (x) => x.answer === "withdrawn",
    );
    expect(xs).toHaveLength(1);
    xs[0]!.answer = "waiting";
    expect(() =>
      checkStandardHistoryCard(c.card, {
        derivation: STANDARD_HISTORY_8,
        policy: c.policy,
        asOf: c.as_of,
        deals: c.deals,
      }),
    ).toThrow(StandardHistoryInputError);
  });
  it("/7 refuses the /8 member forums", () => {
    const c = inputs("seller-tallies");
    expect(
      standardHistoryDealReadable(
        dealNamed(c.deals, "deal-301"),
        STANDARD_HISTORY_7,
      ),
    ).toBe(false);
    expect(
      standardHistoryDealReadable(
        dealNamed(c.deals, "deal-301"),
        STANDARD_HISTORY_8,
      ),
    ).toBe(true);
  });
  it("the per-deal rules refuse a malformed /8 entry", () => {
    const c = inputs("seller-tallies");
    const deal = dealNamed(c.deals, "deal-306");
    deal.forums = ["forum-7f3a"];
    expect(standardHistoryDealReadable(deal, STANDARD_HISTORY_8)).toBe(false);
    expect(() =>
      standardHistoryDealCounted(
        deal,
        STANDARD_HISTORY_8,
        c.card.window,
        c.as_of.anchor_time,
      ),
    ).toThrow(StandardHistoryInputError);
  });
  // SH §16.3, inherited: deal-602's raised condition loss is provisional, so
  // reading it as final without the card's split changed fails the recount.
  it("a provisional raised condition loss counted final", () => {
    const p = recheck("seller-tallies", (deals) => {
      const x = dealNamed(deals, "deal-602").disputes[0] as Obj;
      expect(x.finality).toBe("provisional");
      x.finality = "final";
    });
    expect(p.counts_recompute).toBe("FAIL");
  });
});
