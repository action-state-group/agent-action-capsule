// SPDX-License-Identifier: BSD-3-Clause
// #322: vectors/evidence-request/refusal-small-order-key.json.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { verifyThreeMemberRefusal } from "../src/carried-signatures.js";

const corpus = JSON.parse(
  readFileSync(
    resolve(
      process.cwd(),
      "..",
      "vectors",
      "evidence-request",
      "refusal-small-order-key.json",
    ),
    "utf8",
  ),
) as {
  count: number;
  cases: {
    id: string;
    refusal: Record<string, unknown>;
    expect: { signature: "valid" | "invalid" };
  }[];
};

describe("refusals under a small-order key", () => {
  it("reads every case", () => {
    expect(corpus.cases).toHaveLength(3);
    expect(corpus.count).toBe(3);
  });

  it.each(corpus.cases)("$id", async (testCase) => {
    expect(await verifyThreeMemberRefusal(testCase.refusal)).toBe(
      testCase.expect.signature === "valid" ? "verified" : "invalid",
    );
  });
});
