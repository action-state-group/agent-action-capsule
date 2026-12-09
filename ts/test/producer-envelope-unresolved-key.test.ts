import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { parseCoseKey } from "../src/cosekey.js";
import { verifyRecordSignature } from "../src/producer-envelope-verification.js";

// AAC -07 Key discovery: an ML-DSA envelope whose kid no candidate key
// matches is reported apart from an invalid signature. A record carrying one
// grades `unchecked` (a check that could not run) when its key_id could name
// that key, and `invalid` when it is known not to. These cases need no
// WebCrypto ML-DSA: no signature is checked on any of them.
type RecordCase = {
  name: string;
  record: Record<string, unknown>;
  keys: string[];
};
const corpus = JSON.parse(
  readFileSync(
    resolve(
      import.meta.dirname,
      "..",
      "..",
      "vectors",
      "pq-mldsa",
      "record",
      "vectors.json",
    ),
    "utf8",
  ),
) as { cases: RecordCase[] };
const byName = (name: string): RecordCase =>
  corpus.cases.find((c) => c.name === name)!;
const keysOf = (item: RecordCase) =>
  item.keys.map((k) => parseCoseKey(Uint8Array.from(Buffer.from(k, "hex"))));

const UNRESOLVED =
  ": producer envelope key not resolved (envelope_key_unresolved): no candidate key has the COSE Key Thumbprint in kid";

describe("an ML-DSA record whose key no candidate resolves", () => {
  it("is unchecked with the key-not-resolved message", async () => {
    const item = byName("mldsa65-key-unresolved");
    const { verdict, messages } = await verifyRecordSignature(item.record);
    expect(verdict).toBe("unchecked");
    expect(messages).toEqual([
      `capsule_id=${item.record.capsule_id}${UNRESOLVED}`,
    ]);
  });

  it("is unchecked when only another key is a candidate", async () => {
    const item = byName("mldsa65-key-unresolved-wrong-candidate");
    expect(
      (await verifyRecordSignature(item.record, keysOf(item))).verdict,
    ).toBe("unchecked");
  });

  it("is unchecked for an ML-DSA-87 key_id in the other hash", async () => {
    const item = byName("mldsa87-key-unresolved-keyid-sha384");
    expect((await verifyRecordSignature(item.record)).verdict).toBe(
      "unchecked",
    );
  });

  it("is invalid when key_id is known not to name kid's key", async () => {
    const item = byName("mldsa65-key-unresolved");
    const kid = item.record.key_id as string;
    for (const keyId of [
      // the same hash as kid, another value
      `${kid.slice(0, -2)}${kid.endsWith("00") ? "01" : "00"}`,
      // a SHA-384 length, which -49 does not allow
      "ab".repeat(48),
      // not a thumbprint length
      "ab".repeat(31),
    ])
      expect(
        (await verifyRecordSignature({ ...item.record, key_id: keyId }))
          .verdict,
      ).toBe("invalid");
    expect(
      (await verifyRecordSignature({ ...item.record, key_id: "zz" })).verdict,
    ).toBe("invalid");
  });

  it("stays invalid for a candidate with another alg, as a key error", async () => {
    const item = byName("mldsa65-key-mismatch");
    const { verdict, messages } = await verifyRecordSignature(
      item.record,
      keysOf(item),
    );
    expect(verdict).toBe("invalid");
    expect(messages[0]).toContain(
      "producer envelope key error (envelope_key_mismatch): ",
    );
    // With no candidates the same record is unresolved.
    expect((await verifyRecordSignature(item.record)).verdict).toBe(
      "unchecked",
    );
  });
});
