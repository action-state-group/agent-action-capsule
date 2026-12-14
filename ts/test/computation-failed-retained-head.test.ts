// A hash that cll could not run is not a verdict on a retained head: the check
// rejects with ComputationFailedError, where a proof that is wrong still reads
// as a failure (#968). cll 0.7.0 forwards a rejected WebCrypto digest as the
// DOMException it got; newer cll raises HashFailureError. A plain Error from
// 0.7.0 cannot be told from a malformed-proof Error, so it stays malformed.

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ComputationFailedError } from "../src/json.js";
import { verifyRetainedHead } from "../src/retained-head.js";

const stub = vi.hoisted(() => ({ error: undefined as unknown }));

vi.mock("@action-state-group/cll", async (importOriginal) => {
  const real = await importOriginal<Record<string, unknown>>();
  const verifyConsistency = real.verifyConsistency as (
    ...args: unknown[]
  ) => Promise<boolean>;
  return {
    ...real,
    verifyConsistency: Object.defineProperty(
      async (...args: unknown[]) => {
        if (stub.error !== undefined) throw stub.error;
        return verifyConsistency(...args);
      },
      "length",
      { value: verifyConsistency.length },
    ),
  };
});

afterEach(() => {
  stub.error = undefined;
});

type Case = {
  id: string;
  retained?: unknown;
  current: unknown;
  proof?: unknown;
  expect: { status: string; finding: string | null };
};
const cases = (
  JSON.parse(
    readFileSync(
      resolve(
        process.cwd(),
        "..",
        "vectors",
        "checkpoint-consistency",
        "vectors.json",
      ),
      "utf8",
    ),
  ) as { cases: Case[] }
).cases;
const run = (id: string) => {
  const c = cases.find((candidate) => candidate.id === id)!;
  return verifyRetainedHead(c.retained, c.current, c.proof);
};

const hashFailure = (): Error =>
  Object.assign(new Error("hash failed"), { name: "HashFailureError" });

describe("verifyRetainedHead when the hash fails inside cll", () => {
  it.each([
    [
      "a rejected WebCrypto digest (cll 0.7.0)",
      () => new DOMException("x", "OperationError"),
    ],
    ["a HashFailureError (newer cll)", hashFailure],
  ])("rejects for %s", async (_name, error) => {
    stub.error = error();
    const rejection = await run("pos-grow-3-to-4").then(
      () => undefined,
      (reason: unknown) => reason,
    );
    expect(rejection).toBeInstanceOf(ComputationFailedError);
    expect((rejection as ComputationFailedError).cause).toBe(stub.error);
  });

  it("still reads an error that is not a failed hash as a malformed proof", async () => {
    stub.error = new TypeError("not a proof");
    expect(await run("pos-grow-3-to-4")).toEqual({
      status: "fail",
      finding: "consistency_proof_malformed",
    });
  });

  it("still reads a proof that is not a prefix as a failure", async () => {
    for (const id of ["neg-witness-tampered", "neg-new-peak-tampered"])
      expect(await run(id), id).toEqual({
        status: "fail",
        finding: "retained_head_not_a_prefix",
      });
  });
});
