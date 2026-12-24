// The `leaf` member (Bundle -05 "The leaf of an entry"), as
// python/tests/test_bundle_leaf_format.py checks it: a Bundle from a log in
// either MMR leaf format verifies when it names its format, and only then.
import { describe, expect, it } from "vitest";
import {
  buildEvidenceBundle,
  recordLoggedUnderCheckpoint,
  verifyBundle,
} from "../src/bundle.js";
import { capsule, makeLog, Records } from "./producer-log.js";

type Obj = Record<string, unknown>;
const NEW = "mmr-profile-01",
  OLD = "cll-02";

// Five entries: from the third on, a leaf's MMR position is not its seq.
async function build(
  format: typeof NEW | typeof OLD,
  intervalFrom: number | null,
): Promise<Obj> {
  const records = new Records(),
    ids: string[] = [];
  for (let i = 0; i < 5; i++) {
    const record = await capsule(
      `r${i}`,
      ids.length ? { parent: ids.at(-1)! } : {},
    );
    records.put(record);
    ids.push(record.capsule_id as string);
  }
  const source = await makeLog(ids, records, ids.length, format);
  return (await buildEvidenceBundle(source, {
    root: ids.at(-1)!,
    intervalFrom,
    // The closure stops at the interval: a record below it cannot be carried.
    closureDepth: 5 - (intervalFrom ?? 1),
  })) as Obj;
}

async function check(bundle: Obj, leaf: unknown) {
  const changed = structuredClone(bundle);
  const certificate = changed.completeness_certificate as Obj;
  delete certificate.leaf;
  if (leaf !== undefined) certificate.leaf = leaf;
  const { strict } = await verifyBundle(changed, { strict: true });
  const claim = (name: string) => {
    const { status, findings } = strict.claims.find((c) => c.name === name)!;
    return { status, findings: [...findings] };
  };
  const logged = await Promise.all(
    (changed.records as Obj[]).map((r) =>
      recordLoggedUnderCheckpoint(changed, r.capsule_id as string),
    ),
  );
  return {
    interval: claim("interval_coverage"),
    membership: claim("per_record_membership"),
    logged: logged.filter((signed) => signed !== undefined).length,
  };
}

describe.each([
  ["whole log", 1],
  ["suffix", 2],
  ["producer-selected", null],
])("%s", (_, intervalFrom) => {
  const interval = intervalFrom === null ? "withheld" : "pass";
  it.each([NEW, OLD] as const)("a log in %s", async (format) => {
    const bundle = await build(format, intervalFrom);
    const stated = (bundle.completeness_certificate as Obj).leaf;
    expect(stated).toBe(format === NEW ? NEW : undefined);

    const right = await check(bundle, format);
    expect(right.membership.status).toBe("pass");
    expect(right.interval.status).toBe(interval);
    expect(right.logged).toBe((bundle.records as Obj[]).length);

    const other = await check(bundle, format === NEW ? OLD : NEW);
    expect(other.membership.status).toBe("fail");
    expect(other.logged).toBe(0);

    // Without the member the leaf is the older one.
    const absent = await check(bundle, undefined);
    expect(absent.membership.status).toBe(format === NEW ? "fail" : "pass");

    const invalid = { status: "fail", findings: ["leaf_format_invalid"] };
    for (const value of [
      null,
      "",
      "MMR-PROFILE-01",
      "cll-03",
      1,
      true,
      [NEW],
      {},
    ]) {
      const got = await check(bundle, value);
      expect(got.membership).toEqual(invalid);
      if (intervalFrom === null) expect(got.interval.status).toBe("withheld");
      else expect(got.interval).toEqual(invalid);
      expect(got.logged).toBe(0);
    }
  });
});
