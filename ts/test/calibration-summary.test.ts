import { readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { Ajv2020 } from "ajv/dist/2020.js";
import { describe, expect, it } from "vitest";
import {
  readCalibrationSummary,
  readHumanRating,
} from "../src/calibration-summary.js";

type Obj = Record<string, unknown>;

const repo = resolve(process.cwd(), "..");
const json = (...path: string[]): Obj =>
  JSON.parse(readFileSync(resolve(repo, ...path), "utf8")) as Obj;

// format: date-time is an annotation under 2020-12, as in the Python checker
// (the company judge-record checker attaches no format checker).
const ajv = new Ajv2020({ strict: false, validateFormats: false });
const summarySchema = ajv.compile(
  json("schemas", "judge", "calibration-summary-v1.json"),
);
const ratingSchema = ajv.compile(
  json("schemas", "judge", "human-rating-v1.json"),
);

// Copies of the judge record family's calibration and rating vectors, which live
// with that family at the company home; these two readers stay here.
const judgeRecords = ["ts", "test", "testdata", "judge-records"] as const;
const vectors = (family: string): [string, Obj][] =>
  readdirSync(resolve(repo, ...judgeRecords, family))
    .filter((name) => name.endsWith(".json"))
    .sort()
    .map((name) => [name, json(...judgeRecords, family, name)]);

const records = json("ts", "test", "testdata", "calibration-records.json") as {
  summary: Obj;
  ratings: Obj[];
};
const weekSummary = (
  (
    json("ts", "test", "testdata", "week-bundle-calibration.json")
      .disclosures as Obj
  ).calibration as Obj
).agent_input as Obj;

describe("calibration fixtures validate against the judge schemas", () => {
  it.each([
    ["calibration-records.json summary", records.summary],
    ["week-bundle-calibration.json calibration", weekSummary],
  ])("%s is a valid calibration-summary/v1 record", (_name, record) => {
    expect(summarySchema(record), JSON.stringify(summarySchema.errors)).toBe(
      true,
    );
    expect(readCalibrationSummary(record)).toBeDefined();
  });

  it.each(records.ratings.map((rating, i) => [i + 1, rating] as const))(
    "calibration-records.json rating %d is a valid human-rating/v1 record",
    (_i, rating) => {
      expect(ratingSchema(rating), JSON.stringify(ratingSchema.errors)).toBe(
        true,
      );
      expect(readHumanRating(rating)).toBeDefined();
    },
  );
});

describe("the readers accept exactly what the schemas accept", () => {
  it.each(vectors("calibration-summary"))(
    "calibration-summary vector %s",
    (name, record) => {
      expect(name.startsWith("pos-")).toBe(summarySchema(record));
      expect(readCalibrationSummary(record) !== undefined).toBe(
        summarySchema(record),
      );
    },
  );

  it.each(vectors("human-rating"))("human-rating vector %s", (name, record) => {
    expect(name.startsWith("pos-")).toBe(ratingSchema(record));
    expect(readHumanRating(record) !== undefined).toBe(ratingSchema(record));
  });

  type Mutation = readonly [string, (record: Obj) => void];
  const clause0 = (record: Obj): Obj => (record.clauses as Obj[])[0]!;
  const summaryMutations: Mutation[] = [
    ["a missing record_id", (r) => delete r.record_id],
    ["a missing clauses", (r) => delete r.clauses],
    ["an extra top-level member", (r) => (r.rate = { k: 1, n: 3 })],
    ["an extra member in judge_pin", (r) => ((r.judge_pin as Obj).note = "x")],
    ["an extra member in a KOfN", (r) => ((clause0(r).agreement as Obj).r = 0)],
    ["an extra member in a clause", (r) => (clause0(r).rate = "0.33")],
    [
      "digest_alg other than SHA-256",
      (r) => ((r.judge_pin as Obj).digest_alg = "SHA-384"),
    ],
    [
      "an uppercase-hex digest",
      (r) =>
        ((r.judge_pin as Obj).digest = (
          (r.judge_pin as Obj).digest as string
        ).toUpperCase()),
    ],
    [
      "the wrong citation_purpose",
      (r) => ((r.judge_pin as Obj).citation_purpose = "rated_case"),
    ],
    ["clauses: []", (r) => (r.clauses = [])],
    ["a negative k", (r) => (clause0(r).agreement = { k: -1, n: 3 })],
    ["a fractional k", (r) => (clause0(r).agreement = { k: 1.5, n: 3 })],
    ["an empty record_id", (r) => (r.record_id = "")],
    ["an empty clause_ref", (r) => (clause0(r).clause_ref = "")],
    ["the wrong epistemic_type", (r) => (r.epistemic_type = "human_report")],
  ];
  const ratingMutations: Mutation[] = [
    ["a missing label", (r) => delete r.label],
    ["a missing case", (r) => delete r.case],
    ["an extra top-level member", (r) => (r.note = "x")],
    ["an extra member in case", (r) => ((r.case as Obj).note = "x")],
    [
      "digest_alg other than SHA-256",
      (r) => ((r.case as Obj).digest_alg = "SHA-512"),
    ],
    [
      "an uppercase-hex digest",
      (r) =>
        ((r.case as Obj).digest = (
          (r.case as Obj).digest as string
        ).toUpperCase()),
    ],
    [
      "the wrong citation_purpose",
      (r) => ((r.case as Obj).citation_purpose = "calibrates"),
    ],
    ["an empty record_id", (r) => (r.record_id = "")],
    ["an empty rater_ref", (r) => (r.rater_ref = "")],
    ["an empty label", (r) => (r.label = "")],
    ["the wrong epistemic_type", (r) => (r.epistemic_type = "derived_metric")],
    ["blind false", (r) => (r.blind = false)],
  ];

  const stated = (): Obj => ({
    ...structuredClone(records.ratings[0]!),
    rater: {
      role: "airline support lead",
      qualification: "eight years resolving airline fare and refund disputes",
      stated_by: "rater",
    },
  });
  const rater = (record: Obj): Obj => record.rater as Obj;
  const raterMutations: Mutation[] = [
    ["rater: null", (r) => (r.rater = null)],
    ["rater: a string", (r) => (r.rater = "airline support lead")],
    ["a rater without role", (r) => delete rater(r).role],
    ["a rater without qualification", (r) => delete rater(r).qualification],
    ["a rater without stated_by", (r) => delete rater(r).stated_by],
    ["an empty role", (r) => (rater(r).role = "")],
    ["an empty qualification", (r) => (rater(r).qualification = "")],
    ["an unknown stated_by", (r) => (rater(r).stated_by = "verifier")],
    ["a grader id in rater", (r) => (rater(r).id = "licence:example-0001")],
  ];

  it.each(raterMutations)(
    "human-rating with %s: the reader agrees with the schema",
    (_name, mutate) => {
      const record = stated();
      mutate(record);
      const valid = ratingSchema(record);
      expect(valid).toBe(false);
      expect(readHumanRating(record) !== undefined).toBe(valid);
    },
  );

  it.each(summaryMutations)(
    "calibration-summary with %s: the reader agrees with the schema",
    (_name, mutate) => {
      const record = structuredClone(records.summary);
      mutate(record);
      const valid = summarySchema(record);
      expect(valid).toBe(false);
      expect(readCalibrationSummary(record) !== undefined).toBe(valid);
    },
  );

  it.each(ratingMutations)(
    "human-rating with %s: the reader agrees with the schema",
    (_name, mutate) => {
      const record = structuredClone(records.ratings[0]!);
      mutate(record);
      const valid = ratingSchema(record);
      expect(valid).toBe(false);
      expect(readHumanRating(record) !== undefined).toBe(valid);
    },
  );

  it("refuses k > n, the cross-field rule the schema cannot express (section 8)", () => {
    for (const member of ["agreement", "drift"]) {
      const record = structuredClone(records.summary);
      (record.clauses as Obj[])[0]![member] = { k: 4, n: 3 };
      expect(summarySchema(record)).toBe(true);
      expect(readCalibrationSummary(record)).toBeUndefined();
    }
  });
});

describe("human-rating/v1's optional rater statement (section 5)", () => {
  const vector = (name: string): Obj =>
    json(...judgeRecords, "human-rating", `${name}.json`);

  it("reads the released older rating with no rater member", () => {
    const record = vector("pos-example-org-human-rating");
    expect(Object.hasOwn(record, "rater")).toBe(false);
    const read = readHumanRating(record);
    expect(read).toBeDefined();
    expect(read).not.toHaveProperty("rater");
    expect(read?.raterRef).toBe("principal:example-org-rater-7f3c");
  });

  it("reads a new rating's role, qualification and who stated them", () => {
    const read = readHumanRating(
      vector("pos-example-org-human-rating-stated-qualification"),
    );
    expect(read?.rater).toEqual({
      role: "airline support lead",
      qualification: "eight years resolving airline fare and refund disputes",
      statedBy: "designator",
    });
    expect(read?.raterRef).toBe("principal:example-org-rater-7f3c");
  });

  it.each(["rater", "designator"] as const)(
    "accepts stated_by %s",
    (statedBy) => {
      const record = vector(
        "pos-example-org-human-rating-stated-qualification",
      );
      (record.rater as Obj).stated_by = statedBy;
      expect(ratingSchema(record)).toBe(true);
      expect(readHumanRating(record)?.rater?.statedBy).toBe(statedBy);
    },
  );
});
