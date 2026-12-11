import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { buildVerifiedBundleContext } from "../src/bundle.js";
import { jsonDigest } from "../src/json.js";
import { resultRootGate, RootGateError } from "../src/result-root-gate.js";
import { buildResultRoot, validateEvidenceResult } from "../src/result-root.js";
import { sealEvidenceBundle } from "./helpers/sealed-bundle.js";

type Obj = Record<string, unknown>;

const vector = <T = Obj>(name: string): T =>
  JSON.parse(
    readFileSync(
      resolve(
        import.meta.dirname,
        "..",
        "..",
        "vectors",
        "evidence-result",
        name,
      ),
      "utf8",
    ),
  ) as T;

/**
 * A published evidence-result vector as a Bundle: each of its judge records
 * becomes a Capsule disclosing it as agent_input, and the Result, re-cited to
 * those Capsule IDs, is the root. `omit` leaves records out of the Bundle.
 */
async function calibrationBundle(name: string, omit: number[] = []) {
  const records = vector<Obj[]>(`${name}.records.json`);
  const digests = await Promise.all(records.map((r) => jsonDigest(r)));
  const carried = records
    .map((record, i) => ({ record, alias: digests[i]! }))
    .filter((_, i) => !omit.includes(i));
  const { bundle, ids } = await sealEvidenceBundle({
    root: "result",
    records: [
      ...carried.map(({ alias }) => ({ capsule_id: alias })),
      { capsule_id: "result" },
    ],
    disclosures: {
      ...Object.fromEntries(
        carried.map(({ record, alias }) => [alias, { agent_input: record }]),
      ),
      result: { agent_input: vector(`${name}.json`) },
    },
  });
  return {
    bundle,
    records,
    id: (i: number) => ids[digests[i]!]!,
  };
}

const calibrationClaim = async (bundle: unknown) => {
  const result = await buildResultRoot(bundle);
  const claim = result.claims.find((c) => c.type === "calibration")!;
  return { result, claim };
};

describe("a calibration claim's cited records (#747)", () => {
  const POSITIVE = "pos-example-org-calibration-result";

  it("stands with one summary and its ratings", async () => {
    const { claim, result } = await calibrationClaim(
      (await calibrationBundle(POSITIVE)).bundle,
    );
    expect(claim.failed).toBe(false);
    expect(result.bucketCounts.failed).toBe(0);
  });

  it.each([
    ["neg-calibration-without-summary", "cites 0 calibration-summary/v1"],
    ["neg-calibration-two-summaries", "cites 2 calibration-summary/v1"],
    ["neg-calibration-cites-other-record", "is not a calibration-summary/v1"],
  ])("%s fails the claim", async (name, why) => {
    const { claim, result } = await calibrationClaim(
      (await calibrationBundle(name)).bundle,
    );
    expect(claim.failed).toBe(true);
    expect(claim.failedOn).toBe("calibration");
    expect(claim.failure).toContain(why);
    expect(result.bucketCounts.failed).toBe(1);
    const { met, notMet, notEvaluable } = result.bucketCounts;
    expect(met + notMet + notEvaluable).toBe(result.claims.length - 1);
  });

  it("fails when a cited record is not in the bundle", async () => {
    const { claim } = await calibrationClaim(
      (await calibrationBundle(POSITIVE, [1])).bundle,
    );
    expect(claim.failedOn).toBe("calibration");
    expect(claim.failure).toContain("names no record in this bundle");
  });

  const edit = async (i: number, change: (entry: Obj) => void) => {
    const { bundle, id } = await calibrationBundle(POSITIVE);
    change((bundle.disclosures as Record<string, Obj>)[id(i)]!);
    return (await calibrationClaim(bundle)).claim;
  };

  it("counts a withheld rating as present", async () => {
    const claim = await edit(1, (entry) => delete entry.agent_input);
    expect(claim.failed).toBe(false);
  });

  it("needs its one summary disclosed", async () => {
    const claim = await edit(0, (entry) => delete entry.agent_input);
    expect(claim.failure).toContain("cites 0 calibration-summary/v1");
  });

  it.each([[null], ["x"], [[]]])(
    "does not read a disclosures entry that is %j as withheld",
    async (bad) => {
      const { bundle, id } = await calibrationBundle(POSITIVE);
      const disclosures = bundle.disclosures as Record<string, unknown>;
      delete disclosures[id(1)];
      expect((await calibrationClaim(bundle)).claim.failed).toBe(false);
      disclosures[id(1)] = bad;
      const { claim, result } = await calibrationClaim(bundle);
      expect(claim.failedOn).toBe("calibration");
      expect(result.records.get(id(1))!.agentInput.state).toBe(
        "disclosure_mismatch",
      );
    },
  );

  it("does not read a mismatched disclosure as withheld", async () => {
    const claim = await edit(1, (entry) => {
      entry.agent_input = { record_version: "human-rating/v1" };
    });
    expect(claim.failedOn).toBe("calibration");
    expect(claim.failure).toContain("is not a calibration-summary/v1");
  });
});

describe("the Result-root gate and an absent disclosures (#788)", () => {
  const gate = async (disclosures?: unknown) => {
    const { bundle } = await sealEvidenceBundle({
      root: "result",
      records: [{ capsule_id: "result" }],
    });
    if (disclosures === undefined) delete bundle.disclosures;
    else bundle.disclosures = disclosures;
    const context = await buildVerifiedBundleContext(bundle);
    try {
      resultRootGate(context);
    } catch (error) {
      return error as RootGateError;
    }
    throw new Error("the gate accepted a root that discloses nothing");
  };

  it("reads it as empty: nothing is disclosed", async () => {
    const error = await gate();
    expect(error.kind).toBe("not_result");
    expect(error.notResult?.reason).toBe("nothing_disclosed");
  });

  it.each([[null], [[]], ["x"]])(
    "still refuses disclosures that is %j",
    async (value) => {
      expect((await gate(value)).kind).toBe("bundle_malformed");
    },
  );
});

// #789: already so on main; this holds it.
describe("validateEvidenceResult returns findings for non-JSON references", () => {
  const circular: Obj = {};
  circular.self = circular;

  it.each([
    ["a BigInt", 1n],
    ["a circular object", circular],
  ])("%s", (_name, value) => {
    for (const member of ["contract_ref", "requirement_ref"]) {
      const inClaim = vector("pos-example-org-claims-result.json");
      (inClaim.claims as Obj[])[0]![member] = value;
      expect(validateEvidenceResult(inClaim).join("\n")).toContain(member);
      const covered = vector("pos-example-org-claims-result.json");
      ((covered.aggregate as Obj).coverage as Obj).requirements_covered = [
        { contract_ref: "c", requirement_ref: "r", [member]: value },
      ];
      expect(validateEvidenceResult(covered).join("\n")).toContain(member);
    }
  });
});
