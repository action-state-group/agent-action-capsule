// cll hashes too. When its hash fails it rejects with a HashFailureError
// (checkpointed-local-log#311); this stubs each cll verifier to do that and
// checks that no entry point reads it as an invalid Bundle.

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { verifyBundle } from "../src/bundle.js";
import { ComputationFailedError } from "../src/json.js";
import { sealEvidenceBundle, TEST_KEYS } from "./helpers/sealed-bundle.js";

const stub = vi.hoisted(() => ({
  fails: new Set<string>(),
  silent: new Set<string>(),
  error: Object.assign(new Error("hash failed"), { name: "HashFailureError" }),
}));

vi.mock("@action-state-group/cll", async (importOriginal) => {
  const real = await importOriginal<Record<string, unknown>>();
  const stubbed = (name: string) => {
    const call = real[name] as (...args: unknown[]) => unknown;
    const wrapped = async (...args: unknown[]) => {
      if (stub.fails.has(name)) throw stub.error;
      return stub.silent.has(name) ? undefined : call(...args);
    };
    // The caller reads the arity to tell whether cll takes trusted keys.
    return Object.defineProperty(wrapped, "length", { value: call.length });
  };
  return {
    ...real,
    ...Object.fromEntries(
      [
        "checkpointMetadata",
        "checkpointOutcome",
        "verifyRange",
        "verifyHexInclusion",
        "verifyConsistency",
      ].map((name) => [name, stubbed(name)]),
    ),
  };
});

afterEach(() => {
  stub.fails.clear();
  stub.silent.clear();
});

async function rejected(run: () => Promise<unknown>): Promise<void> {
  const error = await run().then(
    () => undefined,
    (reason: unknown) => reason,
  );
  expect(error).toBeInstanceOf(ComputationFailedError);
  expect((error as ComputationFailedError).cause).toBe(stub.error);
}

const sealed = async () =>
  (
    await sealEvidenceBundle(
      {
        root: "second",
        records: [
          { capsule_id: "first", key_id: TEST_KEYS.a },
          {
            capsule_id: "second",
            key_id: TEST_KEYS.a,
            chain: { parent_capsule_id: "first", relation: "follows" },
          },
        ],
      },
      { signCheckpoint: true },
    )
  ).bundle;

describe("a failed hash inside cll", () => {
  it.each(["checkpointMetadata", "verifyRange", "verifyHexInclusion"])(
    "from %s rejects, never an invalid Bundle",
    async (name) => {
      const bundle = await sealed();
      stub.fails.add(name);
      await rejected(() => verifyBundle(bundle));
      await rejected(() => verifyBundle(bundle, { strict: true }));
    },
  );

  it("from checkpointOutcome, asked why a checkpoint was refused", async () => {
    const bundle = await sealed();
    stub.silent.add("checkpointMetadata");
    stub.fails.add("checkpointOutcome");
    await rejected(() => verifyBundle(bundle, { strict: true }));
  });

  it("from verifyConsistency, in a parent log witness", async () => {
    const vectors = JSON.parse(
      readFileSync(
        resolve(
          process.cwd(),
          "../vectors/bundle/parent-log-witness/vectors.json",
        ),
        "utf8",
      ),
    ) as {
      witness_directory: unknown;
      cases: { id: string; bundle: Record<string, unknown> }[];
    };
    const { bundle } = vectors.cases.find(
      (c) => c.id === "pos-witnessed-part",
    )!;
    const options = {
      strict: true,
      witnessDirectory: vectors.witness_directory,
    } as const;
    expect((await verifyBundle(bundle, options)).strict.verdict).toBe("VALID");
    stub.fails.add("verifyConsistency");
    await rejected(() => verifyBundle(bundle, options));
  });
});
