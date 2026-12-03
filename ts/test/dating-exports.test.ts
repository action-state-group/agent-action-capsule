// The outcome card's dating rule as public API (agent-action-capsule#757):
// caseRecord, conversationDate, buildDating and hostCaseDay, through the
// Node and the browser package entry, each against literal expected values.
// buildOutcomeReportModel's own dating (host day over record day, judgedDay
// kept, the dating summary) stays covered with literal values by
// outcome-report.test.ts ("caseDays: host-supplied source day per case"),
// which this change leaves as it was.
import { describe, expect, it } from "vitest";
import * as browserEntry from "../src/browser.js";
import * as entry from "../src/index.js";
import {
  buildDating,
  caseRecord,
  conversationDate,
  hostCaseDay,
  type CaseDays,
  type CitedRecord,
  type ResultClaim,
  type ResultRoot,
} from "../src/index.js";

const record = (r: Record<string, unknown>): CitedRecord =>
  r as unknown as CitedRecord;
const claim = (...digests: string[]): ResultClaim =>
  ({
    evidence: digests.map((digest) => ({ digest, resolved: true })),
  }) as unknown as ResultClaim;
const root = (records: Record<string, CitedRecord>): ResultRoot =>
  ({ records: new Map(Object.entries(records)) }) as unknown as ResultRoot;

describe("the package entries", () => {
  it("export the dating functions from the Node and the browser entry", () => {
    for (const e of [entry, browserEntry] as Record<string, unknown>[])
      for (const name of [
        "caseRecord",
        "conversationDate",
        "buildDating",
        "hostCaseDay",
      ])
        expect(typeof e[name], name).toBe("function");
  });
});

describe("conversationDate", () => {
  it("dates a backfilled record by its source's time, with the import time", () => {
    expect(
      conversationDate(
        record({
          stated: {
            timestamp: "2026-09-23T10:00:00Z",
            provenanceMode: {
              mode: "backfilled",
              source_asserted_at: "2026-03-01T08:30:00+01:00",
              imported_at: "2026-09-20T00:00:00Z",
            },
          },
        }),
        "2026-09-23",
      ),
    ).toEqual({
      basis: "source",
      date: "2026-03-01",
      stated: "2026-03-01T08:30:00+01:00",
      zone: "stated",
      importedAt: "2026-09-20T00:00:00Z",
    });
  });

  it("dates a plain record by its own timestamp, saying when it states no zone", () => {
    expect(
      conversationDate(
        record({ stated: { timestamp: "2026-04-02T11:00:00" } }),
        "2026-09-23",
      ),
    ).toEqual({
      basis: "record",
      date: "2026-04-02",
      stated: "2026-04-02T11:00:00",
      zone: "not-stated",
    });
  });

  it("falls back to the judged day without a record or a readable time", () => {
    const judged = { basis: "judged", date: "2026-09-23" };
    expect(conversationDate(undefined, "2026-09-23")).toEqual(judged);
    expect(
      conversationDate(
        record({ stated: { timestamp: "yesterday" } }),
        "2026-09-23",
      ),
    ).toEqual(judged);
    expect(
      conversationDate(
        record({
          stated: {
            timestamp: "2026-04-02T11:00:00Z",
            provenanceMode: { mode: "backfilled" },
          },
        }),
        "2026-09-23",
      ),
    ).toEqual(judged);
  });
});

describe("caseRecord", () => {
  const stated = { timestamp: "2026-04-02T11:00:00Z" };
  it("finds the cited record that carries the case, or the plain case record", () => {
    const carried = record({
      capsuleId: "book-1",
      carriedCapsuleId: "case-1",
      stated,
    });
    const plain = record({ capsuleId: "case-2", stated });
    const result = root({ "book-1": carried, "case-2": plain });
    expect(caseRecord(result, [claim("book-1")], "case-1")).toBe(carried);
    expect(caseRecord(result, [claim("case-2")], "case-2")).toBe(plain);
  });

  it("finds nothing without a case id, a stated time or a matching record", () => {
    const result = root({
      "case-1": record({ capsuleId: "case-1" }),
      "book-2": record({ capsuleId: "case-2", bookRecordId: "book-2", stated }),
      other: record({ capsuleId: "other", stated }),
    });
    expect(caseRecord(result, [claim("other")], undefined)).toBeUndefined();
    expect(caseRecord(result, [claim("case-1")], "case-1")).toBeUndefined();
    expect(caseRecord(result, [claim("book-2")], "case-2")).toBeUndefined();
    expect(
      caseRecord(result, [claim("other", "missing")], "case-9"),
    ).toBeUndefined();
  });
});

describe("hostCaseDay", () => {
  const days: CaseDays = {
    "cb-a": "2026-03-01",
    "cb-b": "2026-03-02",
    "cb-a2": "2026-03-01",
    bad: "2026-02-30",
    early: "0099-03-01",
  };
  it("gives the one day the cited entries agree on", () => {
    expect(hostCaseDay(days, [claim("report", "cb-a")])).toBe("2026-03-01");
    expect(hostCaseDay(days, [claim("cb-a"), claim("cb-a2")])).toBe(
      "2026-03-01",
    );
    expect(hostCaseDay(days, [claim("early")])).toBe("0099-03-01");
  });

  it("gives no day for disagreeing, invalid, absent or inherited entries", () => {
    expect(hostCaseDay(days, [claim("cb-a", "cb-b")])).toBeUndefined();
    expect(hostCaseDay(days, [claim("bad")])).toBeUndefined();
    expect(hostCaseDay(days, [claim("report")])).toBeUndefined();
    expect(hostCaseDay(undefined, [claim("cb-a")])).toBeUndefined();
    expect(hostCaseDay(days, [claim("toString")])).toBeUndefined();
    // An inherited entry with a real day is not the host's: only own keys count.
    const inherited = Object.create({ "cb-proto": "2026-03-03" }) as CaseDays;
    expect(hostCaseDay(inherited, [claim("cb-proto")])).toBeUndefined();
    const own = Object.assign(Object.create({ "cb-proto": "2026-03-03" }), {
      "cb-proto": "2026-03-04",
    }) as CaseDays;
    expect(hostCaseDay(own, [claim("cb-proto")])).toBe("2026-03-04");
  });
});

describe("buildDating", () => {
  const at = (
    basis: "source" | "record" | "judged",
    judgedDay: string,
    zone?: string,
  ) =>
    ({
      dated: {
        basis,
        date: "2026-03-01",
        ...(zone === undefined ? {} : { zone }),
      },
      judgedDay,
    }) as Parameters<typeof buildDating>[0][number];

  it("names the one basis, or mixed, with the counts, judged days and zoneless count", () => {
    expect(
      buildDating([
        at("record", "2026-09-24", "stated"),
        at("record", "2026-09-23"),
      ]),
    ).toEqual({
      basis: "record",
      counts: { source: 0, record: 2, judged: 0 },
      judgedDays: ["2026-09-23", "2026-09-24"],
      zoneNotStated: 0,
    });
    expect(
      buildDating([
        at("source", "2026-09-23", "not-stated"),
        at("judged", "2026-09-23"),
      ]),
    ).toEqual({
      basis: "mixed",
      counts: { source: 1, record: 0, judged: 1 },
      judgedDays: ["2026-09-23"],
      zoneNotStated: 1,
    });
  });

  it("calls an empty set judged", () => {
    expect(buildDating([])).toEqual({
      basis: "judged",
      counts: { source: 0, record: 0, judged: 0 },
      judgedDays: [],
      zoneNotStated: 0,
    });
  });
});
