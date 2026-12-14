// A WebCrypto verify that rejects is not "invalid" for a carried refusal or
// response: the hooks reject with ComputationFailedError, where a signature
// that is wrong without it still reads invalid (#968).

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  verifyCarriedRefusal,
  verifyCarriedResponse,
} from "../src/carried-signatures.js";
import {
  everyFailureRejects,
  failing,
  operationError,
} from "./helpers/failing-subtle.js";

type Case = {
  id: string;
  kind: "refusal" | "response";
  object: Record<string, unknown>;
  expect: { state: string };
};
const cases = (
  JSON.parse(
    readFileSync(
      resolve(
        process.cwd(),
        "..",
        "vectors",
        "bundle",
        "composed-signature-profiles",
        "vectors.json",
      ),
      "utf8",
    ),
  ) as { cases: Case[] }
).cases;
const hook = (c: Case) =>
  c.kind === "refusal" ? verifyCarriedRefusal : verifyCarriedResponse;
const byId = (id: string) => cases.find((c) => c.id === id)!;

afterEach(() => vi.unstubAllGlobals());

describe("carried signature hooks with a failing WebCrypto", () => {
  it.each([
    "three-member-verified",
    "whole-refusal-verified",
    "response-verified",
  ])("%s rejects whichever call fails", async (id) => {
    const c = byId(id);
    expect(
      await everyFailureRejects(
        () => hook(c)(c.object),
        ["importKey", "verify"],
      ),
    ).toBeGreaterThan(0);
  });

  it.each([
    "three-member-tampered",
    "response-tampered",
    "whole-refusal-member-changed",
  ])("%s still reads invalid with a working WebCrypto", async (id) => {
    const c = byId(id);
    expect(await hook(c)(c.object)).toBe("invalid");
  });

  it.each(["three-member-short-key", "response-key-without-sig"])(
    "%s is invalid before any call, so a failing WebCrypto changes nothing",
    async (id) => {
      const c = byId(id);
      expect(
        await failing(
          () => operationError(),
          () => hook(c)(c.object),
        ),
      ).toBe("invalid");
    },
  );
});
