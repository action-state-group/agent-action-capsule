// An out-of-order checkpoint whose claims cll could not read (a failed hash,
// checkpointed-local-log#311) shows nothing about the stated copies, so it is
// never reported as only the encoding: the checkpoint claim is withheld.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, expect, it, vi } from "vitest";
import { verifyBundle } from "../src/bundle.js";

const stub = vi.hoisted(() => ({
  fails: false,
  error: Object.assign(new Error("hash failed"), { name: "HashFailureError" }),
}));

vi.mock("@action-state-group/cll", async (importOriginal) => {
  const real = await importOriginal<Record<string, unknown>>();
  const detail = real.checkpointOutcomeDetail as (
    ...args: unknown[]
  ) => Promise<unknown>;
  return {
    ...real,
    checkpointOutcomeDetail: async (...args: unknown[]) => {
      if (stub.fails) throw stub.error;
      return detail(...args);
    },
  };
});

afterEach(() => {
  stub.fails = false;
});

const cases = JSON.parse(
  readFileSync(
    resolve(import.meta.dirname, "../../vectors/bundle/strict/vectors.json"),
    "utf8",
  ),
).checkpoint_outcomes.cases as { id: string; bundle: unknown }[];
const bundle = cases.find(
  (c) => c.id === "eddsa-claims-out-of-order-root-changed",
)!.bundle;

it("names the changed root when cll reads the claims", async () => {
  const { strict } = await verifyBundle(bundle, { strict: true });
  expect(strict.claims.find((x) => x.name === "checkpoint")!.findings).toEqual([
    "checkpoint_field_mismatch:root",
  ]);
});

it("does not report the order when cll's hash fails reading the claims", async () => {
  stub.fails = true;
  const { strict } = await verifyBundle(bundle, { strict: true });
  expect(strict.claims.find((x) => x.name === "checkpoint")).toMatchObject({
    status: "withheld",
    findings: ["checkpoint_unverified"],
  });
});
