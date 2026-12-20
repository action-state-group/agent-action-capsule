// standard_history/7 (SH §16), as go/standardhistory/standardhistory7_test.go
// reads it. go/standardhistory/testdata/finality-7.json and vectors-7.json are
// copied unchanged from evidencebook testdata/standard-history-v0 at
// evidencebook 962129bce (the same bytes as on its main b312155d).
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

const vectors = (): Obj[] =>
  (JSON.parse(data("vectors-7.json")) as Obj).cases as Obj[];
/** The inputs of the case provisional-and-final, freshly parsed. */
const provisional = (): Obj =>
  vectors().find((c) => c.id === "provisional-and-final")!.inputs as Obj;

describe("standard_history/7 vectors", () => {
  const set = JSON.parse(data("vectors-7.json")) as Obj;
  it("holds every case", () => {
    expect(set.cases).toHaveLength(set.count);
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
    const card = provisional().card as Obj;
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

// The recount reads each dispute's finality (SH §16.2, §16.3): deal-308's
// received loss and deal-602's raised condition loss are provisional, so
// neither is a final loss.
describe("standard_history/7 recount", () => {
  const load = () => provisional();
  const check = (deal: string, edit: (d: Obj) => void) => {
    const c = load();
    for (const d of c.deals as Obj[]) if (d.deal === deal) edit(d.disputes[0]);
    return checkStandardHistoryCard(c.card, {
      derivation: STANDARD_HISTORY_7,
      policy: c.policy,
      asOf: c.as_of,
      deals: c.deals,
    });
  };
  it("intact deals recount to the card", () => {
    const p = check("deal-308", () => {});
    for (const k of Object.keys(p)) expect(p[k as keyof typeof p]).toBe("PASS");
  });
  // A raised condition claim lost with a final ruling is in lost (SH §16.3):
  // with deal-602's ruling final and the card's split updated, the recount
  // holds only if lost is 1.
  it("a final raised condition loss counts in lost", () => {
    const run = (lost: number) => {
      const c = load();
      for (const d of c.deals as Obj[])
        if (d.deal === "deal-602") d.disputes[0].finality = "final";
      const bo = c.card.disputes.raised.by_outcome;
      bo.against_provisional = 0;
      bo.against_final = 1;
      c.card.condition_claims.lost = lost;
      return checkStandardHistoryCard(c.card, {
        derivation: STANDARD_HISTORY_7,
        policy: c.policy,
        asOf: c.as_of,
        deals: c.deals,
      });
    };
    expect(run(0).counts_recompute).toBe("FAIL");
    for (const v of Object.values(run(1))) expect(v).toBe("PASS");
  });
  const recount: [string, string, (d: Obj) => void][] = [
    [
      "a provisional received loss counted final",
      "deal-308",
      (d) => {
        d.finality = "final";
      },
    ],
    [
      "a provisional raised condition loss counted final (lost)",
      "deal-602",
      (d) => {
        d.finality = "final";
      },
    ],
    [
      "a final ruling counted provisional",
      "deal-302",
      (d) => {
        d.finality = "provisional";
      },
    ],
  ];
  for (const [name, deal, edit] of recount)
    it(name, () => {
      expect(check(deal, edit).counts_recompute).toBe("FAIL");
    });
  const bad: [string, string, (d: Obj) => void][] = [
    [
      "finality missing",
      "deal-308",
      (d) => {
        delete d.finality;
      },
    ],
    [
      "finality unknown",
      "deal-308",
      (d) => {
        d.finality = "later";
      },
    ],
    [
      "finality not a string",
      "deal-308",
      (d) => {
        d.finality = 1;
      },
    ],
    [
      "finality none for a ruled dispute",
      "deal-308",
      (d) => {
        d.finality = "none";
      },
    ],
    [
      "finality final for an open dispute",
      "deal-307",
      (d) => {
        d.finality = "final";
      },
    ],
    [
      "finality provisional for an open one",
      "deal-307",
      (d) => {
        d.finality = "provisional";
      },
    ],
    [
      "finality under another case",
      "deal-308",
      (d) => {
        delete d.finality;
        d.Finality = "final";
      },
    ],
  ];
  for (const [name, deal, edit] of bad)
    it(`input error: ${name}`, () => {
      expect(() => check(deal, edit)).toThrow();
    });
});
