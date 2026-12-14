import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { decodeFragment } from "../../src/bundle.js";

// Inputs of the verifier batch tests: the case file Go, Python, TypeScript
// and Rust share, and published vectors read (never changed) as fixtures.

export type Obj = Record<string, unknown>;

const root = resolve(import.meta.dirname, "..", "..", "..");
const parsed = (...path: string[]) =>
  decodeFragment(
    readFileSync(resolve(root, ...path)).toString("base64url"),
  ) as Obj;

export const batchCases = () =>
  parsed("vectors", "bundle", "verifier-batch", "vectors.json") as {
    empty_history_strict: {
      id: string;
      require_signature: boolean;
      bundle: Obj;
      expect: {
        verdict: string;
        history_state: string | null;
        since?: string | null;
        plain_graph_closure_findings?: string[];
        claims?: Record<string, { status: string; findings: string[] }>;
      };
    }[];
    repeated_seq: {
      id: string;
      bundle: Obj;
      expect_per_record_membership: { status: string; findings: string[] };
    }[];
  };

export const vectorBundle = (set: string, id: string): Obj =>
  structuredClone(
    (
      parsed("vectors", "bundle", set, "vectors.json") as unknown as {
        cases: { id: string; bundle: Obj }[];
      }
    ).cases.find((c) => c.id === id)!.bundle,
  );

/** An empty-history Bundle, with no checkpoint. */
export const emptyHistory = (): Obj =>
  structuredClone(batchCases().empty_history_strict[0]!.bundle);

/** The empty-history member of a published composed case: a signed checkpoint. */
export function signedEmptyHistory(): Obj {
  const cases = (
    parsed("vectors", "bundle", "composed-history", "vectors.json") as {
      cases: { id: string; container: Obj }[];
    }
  ).cases;
  const container = cases.find(
    (c) => c.id === "history-empty-history-half",
  )!.container;
  const members = (
    (container.extensions as Obj)["composed/v1"] as {
      members: { bundle?: Obj }[];
    }
  ).members;
  return structuredClone(
    members.find(
      (m) =>
        Array.isArray(m.bundle?.records) &&
        (m.bundle.records as unknown[]).length === 0,
    )!.bundle!,
  );
}

/** `bundle` with the last byte of its checkpoint signature flipped. */
export function brokenCheckpoint(bundle: Obj): Obj {
  const checkpoint = bundle.checkpoint as Obj;
  const cose = Buffer.from(checkpoint.cose as string, "base64url");
  cose[cose.length - 1]! ^= 1;
  return {
    ...bundle,
    checkpoint: { ...checkpoint, cose: cose.toString("base64url") },
  };
}

/** `bundle` without `checkpoint.cose`. */
export function unsignedCheckpoint(bundle: Obj): Obj {
  const { cose: _cose, ...checkpoint } = bundle.checkpoint as Obj;
  return { ...bundle, checkpoint };
}

/**
 * Empty histories that fail a check of their own, which a page must never
 * state as "No history": the Bundle, and what shows the failure.
 */
export const failingEmptyHistories = (): [string, Obj][] => [
  [
    "a null checkpoint signature",
    { ...emptyHistory(), checkpoint: { cose: null } },
  ],
  [
    "a failed composed/v1 extension",
    { ...emptyHistory(), extensions: { "composed/v1": {} } },
  ],
  [
    "a bundle digest that cannot be computed",
    { ...emptyHistory(), extensions: { "x-note": 1.5 } },
  ],
];
