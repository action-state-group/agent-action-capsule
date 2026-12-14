// A WebCrypto verify that rejects is not a verdict on a history_card/2: the
// check rejects with ComputationFailedError, where an input wrong without it
// still reads as its finding (#968).

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { checkHistoryCard2 } from "../src/history-card.js";
import { ComputationFailedError } from "../src/json.js";
import {
  everyFailureRejects,
  failing,
  operationError,
} from "./helpers/failing-subtle.js";

const corpus = JSON.parse(
  readFileSync(
    resolve(
      process.cwd(),
      "..",
      "vectors",
      "evidence-request",
      "history-card-2.json",
    ),
    "utf8",
  ),
) as {
  log_keys: string[];
  cases: {
    id: string;
    card: unknown;
    anchor: string;
    expect: { valid: boolean; finding: string | null };
  }[];
};

const check = (id: string) => {
  const c = corpus.cases.find((candidate) => candidate.id === id)!;
  return () => checkHistoryCard2(c.card, c.anchor, corpus.log_keys);
};

afterEach(() => vi.unstubAllGlobals());

describe("checkHistoryCard2 with a failing WebCrypto", () => {
  it("rejects whichever verify fails, checkpoint or receipt", async () => {
    // valid-profile-members carries receipts, so both verifies are reached.
    expect(
      await everyFailureRejects(check("valid-profile-members"), ["verify"]),
    ).toBeGreaterThan(1);
  });

  it("rejects when only a receipt's verify fails", async () => {
    // A receipt signs the JCS of {checkpoint, witness}; a checkpoint signs COSE.
    const run = check("valid-profile-members");
    const witnessVerify = (
      method: string,
      _call: number,
      args: unknown[],
    ): unknown =>
      method === "verify" &&
      new TextDecoder()
        .decode(args[3] as Uint8Array)
        .startsWith('{"checkpoint":"')
        ? operationError()
        : undefined;
    await expect(failing(witnessVerify, run)).rejects.toBeInstanceOf(
      ComputationFailedError,
    );
  });

  it("still reads a bad checkpoint signature and a bad receipt as findings", async () => {
    for (const id of ["checkpoint-bad-signature", "receipt-bad-signature"]) {
      const c = corpus.cases.find((candidate) => candidate.id === id)!;
      expect(await check(id)(), id).toBe(c.expect.finding);
    }
  });

  it("still reads an input wrong before any verify as its finding", async () => {
    // Nothing reaches WebCrypto, so a failing one changes nothing.
    const c = corpus.cases.find((x) => x.id === "malformed-card-not-a-map")!;
    const run = check("malformed-card-not-a-map");
    expect(
      await failing(
        (method) => (method === "verify" ? operationError() : undefined),
        run,
      ),
    ).toBe(c.expect.finding);
  });
});
