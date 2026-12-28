import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { decodeCapsuleJson } from "../src/verify.js";

// vectors/cross-language/duplicate-member-names.json: the decoder refuses JSON
// text in which an object, at any depth, holds one member name twice, as Go,
// Python and Rust do.

const doc = JSON.parse(
  readFileSync(
    resolve(
      process.cwd(),
      "..",
      "vectors",
      "cross-language",
      "duplicate-member-names.json",
    ),
    "utf8",
  ),
) as { cases: { id: string; accept: boolean; json: string }[] };

describe("repeated member names", () => {
  for (const c of doc.cases)
    it(`${c.accept ? "read" : "refuse"} ${c.id}`, () => {
      if (c.accept)
        expect(Object.keys(decodeCapsuleJson(c.json))).toEqual(
          Object.keys(JSON.parse(c.json) as object),
        );
      else expect(() => decodeCapsuleJson(c.json)).toThrow(/duplicate/iu);
    });
});
