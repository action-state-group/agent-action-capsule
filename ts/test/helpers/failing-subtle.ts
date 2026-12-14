// Runs code over a SubtleCrypto whose calls reject on demand, to show a failed
// computation is not read as a verdict (ComputationFailedError, #967).

import { expect, vi } from "vitest";
import { ComputationFailedError } from "../../src/json.js";

export type Method = "digest" | "importKey" | "verify";

const realSubtle = globalThis.crypto.subtle;

/**
 * Runs `run` over a fresh SubtleCrypto (nothing cached from an earlier run
 * answers for it). A call rejects with the error `fails` returns for it, and
 * proceeds when it returns undefined. `fails` sees the method, the call's
 * index among all calls and its args.
 */
export async function failing<T>(
  fails: (method: Method, call: number, args: unknown[]) => unknown,
  run: () => Promise<T>,
): Promise<T> {
  let call = 0;
  const wrap =
    (method: Method) =>
    (...args: unknown[]) => {
      const error = fails(method, call++, args);
      if (error !== undefined) return Promise.reject(error);
      return (
        realSubtle[method] as (...a: unknown[]) => Promise<unknown>
      ).apply(realSubtle, args);
    };
  vi.stubGlobal("crypto", {
    subtle: {
      digest: wrap("digest"),
      importKey: wrap("importKey"),
      verify: wrap("verify"),
    },
  });
  try {
    return await run();
  } finally {
    vi.unstubAllGlobals();
  }
}

export const operationError = (): DOMException =>
  new DOMException("injected", "OperationError");

/** How many SubtleCrypto calls one run makes. */
export async function countCalls(run: () => Promise<unknown>): Promise<number> {
  let count = 0;
  await failing(() => void count++, run);
  return count;
}

/**
 * Rejects each SubtleCrypto call of `run` in turn (only calls of `methods`)
 * and expects every one to reject with ComputationFailedError: a run whose
 * answer rests on a computation never resolves when that computation fails.
 * Returns how many calls it failed, so a test can show the sweep was not empty.
 */
export async function everyFailureRejects(
  run: () => Promise<unknown>,
  methods: readonly Method[],
): Promise<number> {
  const total = await countCalls(run);
  let failed = 0;
  for (let target = 0; target < total; target++) {
    let method: Method | undefined;
    const outcome = await failing(
      (called, call) => {
        if (call !== target) return undefined;
        method = called;
        return methods.includes(called) ? operationError() : undefined;
      },
      () =>
        run().then(
          () => undefined,
          (reason: unknown) => reason,
        ),
    );
    if (method === undefined || !methods.includes(method)) continue;
    failed++;
    expect(outcome, `call ${target} (${method})`).toBeInstanceOf(
      ComputationFailedError,
    );
  }
  return failed;
}
