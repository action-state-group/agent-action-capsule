// A cll that predates the leaf formats ignores the format argument and checks
// every proof by the `cll-02` rule. Verification must refuse it instead.
import { describe, expect, it, vi } from "vitest";
import {
  buildEvidenceBundle,
  recordLoggedUnderCheckpoint,
  verifyBundle,
} from "../src/bundle.js";
import { CllLeafFormatError } from "../src/cll.js";
import { capsule, makeLog, Records } from "./producer-log.js";

// cll as it is, with its two verifiers counted. `becomeOlder` then takes away
// the export that says it computes both leaves, which 0.11.0 does not have.
const peer = vi.hoisted(() => ({
  range: 0,
  inclusion: 0,
  module: {} as Record<string, unknown>,
}));
vi.mock("@action-state-group/cll", async (importOriginal) => {
  const actual =
    await importOriginal<typeof import("@action-state-group/cll")>();
  Object.assign(peer.module, actual, {
    verifyRange: (...args: Parameters<typeof actual.verifyRange>) => {
      peer.range++;
      return actual.verifyRange(...args);
    },
    verifyHexInclusion: (
      ...args: Parameters<typeof actual.verifyHexInclusion>
    ) => {
      peer.inclusion++;
      return actual.verifyHexInclusion(...args);
    },
  });
  return peer.module;
});

// Bundles are built with the whole cll: the builder checks what it builds.
function becomeOlder() {
  delete peer.module.requireLeafFormat;
  peer.range = peer.inclusion = 0;
}

async function build(format: "mmr-profile-01" | "cll-02") {
  const records = new Records(),
    ids: string[] = [];
  for (let i = 0; i < 3; i++) {
    const record = await capsule(
      `r${i}`,
      ids.length ? { parent: ids.at(-1)! } : {},
    );
    records.put(record);
    ids.push(record.capsule_id as string);
  }
  const source = await makeLog(ids, records, ids.length, format);
  const bundle = await buildEvidenceBundle(source, {
    root: ids.at(-1)!,
    intervalFrom: 1,
    closureDepth: 4,
  });
  return { bundle: bundle as Record<string, unknown>, ids };
}

describe("a cll without leaf formats", () => {
  it("is refused for mmr-profile-01 on both verifiers, and never asked", async () => {
    const { bundle, ids } = await build("mmr-profile-01");
    const older = await build("cll-02");
    becomeOlder();
    await expect(verifyBundle(bundle, { strict: true })).rejects.toThrow(
      CllLeafFormatError,
    );
    await expect(recordLoggedUnderCheckpoint(bundle, ids[0]!)).rejects.toThrow(
      CllLeafFormatError,
    );
    expect([peer.range, peer.inclusion]).toEqual([0, 0]);

    // The rule it has is still checked.
    const { strict } = await verifyBundle(older.bundle, { strict: true });
    const claim = strict.claims.find((c) => c.name === "interval_coverage");
    expect(claim?.status).toBe("pass");
    expect(
      await recordLoggedUnderCheckpoint(older.bundle, older.ids[0]!),
    ).toBeDefined();
    expect(peer.range).toBeGreaterThan(0);
    expect(peer.inclusion).toBeGreaterThan(0);
  });
});
