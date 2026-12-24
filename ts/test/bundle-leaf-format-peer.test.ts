// A cll that predates the leaf formats ignores the format argument and checks
// every proof by the `cll-02` rule. Verification must refuse it instead.
import { describe, expect, it, vi } from "vitest";
import { verifyProof } from "../src/cll-checkpoint.js";
import { CllLeafFormatError } from "../src/cll.js";

const calls: unknown[][] = [];
// The shape of cll 0.11.0: no `requireLeafFormat`, six-argument verifier.
vi.mock("@action-state-group/cll", () => ({
  rootFromPeaks: async () => new Uint8Array(32),
  verifyHexInclusion: async (...args: unknown[]) => {
    calls.push(args);
    return true;
  },
}));

const proof = {
  kind: "inclusion" as const,
  v: 1 as const,
  size: 1,
  leaf_index: 0,
  witness: [],
  peaks_left: [],
  peaks_right: [],
};

describe("a cll without leaf formats", () => {
  it("is refused for mmr-profile-01, and never asked", async () => {
    await expect(
      verifyProof("mmr-profile-01", new Uint8Array(32), "00".repeat(32), proof),
    ).rejects.toThrow(CllLeafFormatError);
    expect(calls).toHaveLength(0);
  });

  it("still checks cll-02, the rule it has", async () => {
    await expect(
      verifyProof("cll-02", new Uint8Array(32), "00".repeat(32), proof),
    ).resolves.toBe(true);
    expect(calls).toHaveLength(1);
  });
});
