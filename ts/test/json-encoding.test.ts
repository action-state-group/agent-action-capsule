import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { decodeFragment } from "../src/bundle.js";
import { decodeStrictJson, jcs, sha256Hex, utf8JsonText } from "../src/json.js";
import { decodeCapsuleJson } from "../src/verify.js";

// vectors/json-encoding/ (#1043): a JSON text is UTF-8 with no byte order mark;
// a leading EF BB BF, UTF-16, UTF-32 and invalid UTF-8 are refused as malformed,
// as in Go, Python and Rust.

interface EncodingCase {
  readonly id: string;
  readonly accept: boolean;
  readonly hex: string;
  readonly fragment: string;
  readonly value?: unknown;
  readonly jcs_sha256?: string;
}

const doc = JSON.parse(
  readFileSync(
    resolve(process.cwd(), "..", "vectors", "json-encoding", "cases.json"),
    "utf8",
  ),
) as { cases: EncodingCase[] };

const bytesOf = (hex: string): Uint8Array =>
  Uint8Array.from(Buffer.from(hex, "hex"));
const accepted = doc.cases.filter((c) => c.accept);
const refused = doc.cases.filter((c) => !c.accept);

describe("json-encoding vectors", () => {
  it("hold accepted and refused cases", () => {
    expect(accepted.length).toBeGreaterThan(0);
    expect(refused.length).toBeGreaterThan(0);
  });

  for (const c of accepted) {
    it(`read ${c.id} as the value in the file`, async () => {
      const data = bytesOf(c.hex);
      expect(decodeCapsuleJson(data)).toEqual(c.value);
      expect(decodeFragment(c.fragment)).toEqual(c.value);
      expect(JSON.parse(utf8JsonText(data))).toEqual(c.value);
      expect(await sha256Hex(jcs(c.value))).toBe(c.jcs_sha256);
    });
  }

  for (const c of refused) {
    it(`refuse ${c.id}`, () => {
      const data = bytesOf(c.hex);
      expect(() => decodeCapsuleJson(data)).toThrow();
      expect(() => decodeStrictJson(data)).toThrow();
      // Without a mark, UTF-16 and UTF-32 are valid UTF-8 text holding NULs, which no JSON.parse reads.
      expect(() => JSON.parse(utf8JsonText(data))).toThrow();
      expect(() => decodeFragment(c.fragment)).toThrow();
    });
  }

  it("refuse a string that starts with a byte order mark", () => {
    expect(() => decodeStrictJson('﻿{"a":"b"}')).toThrow(SyntaxError);
    expect(() => decodeCapsuleJson('﻿{"a":"b"}')).toThrow();
  });

  // settlement, witness and result-root read JSON with their own JSON.parse (so numbers and
  // duplicate names read as before) and share this helper for the bytes: a bare TextDecoder
  // there would drop a leading mark again.
  for (const file of ["settlement", "witness", "result-root"]) {
    it(`read ${file} JSON text through utf8JsonText, never a bare TextDecoder`, () => {
      const source = readFileSync(
        resolve(process.cwd(), "src", `${file}.ts`),
        "utf8",
      );
      expect(source).toContain("utf8JsonText(");
      expect(source).not.toContain("TextDecoder(");
    });
  }
});
