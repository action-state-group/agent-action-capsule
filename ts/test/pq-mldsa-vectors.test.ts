// vectors/pq-mldsa/envelope: ML-DSA Producer Envelopes and the CNSA 2.0 kid
// (draft-mih-scitt-agent-action-capsule-07, Signature algorithms).
//
// Every case of the shared corpus must give the vector's finding codes,
// verified alg and public key, as the Go verifier does, wherever the runtime
// has WebCrypto ML-DSA (Node from 24.7). A runtime without it must report a
// case that reaches the signature check as "not checked", never as a failed
// signature, and every case that fails earlier exactly as expected.
//
// AAC_REQUIRE_MLDSA=1 (the required ML-DSA CI job) fails unless the runtime
// has ML-DSA and every positive case verifies, so a broken probe cannot turn
// the positives into skips.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { mldsaAvailable, probeMlDsa } from "../src/json.js";
import {
  parseCoseKey,
  verifyProducerEnvelope,
  verifyRecordSignature,
  type CoseKey,
} from "../src/producer-envelope-verification.js";

interface Case {
  name: string;
  capsule_id: string;
  envelope: string;
  keys: string[];
  expected: {
    ok: boolean;
    finding_codes: string[];
    alg: number | null;
    public_key_hex: string | null;
  };
}
const corpus = JSON.parse(
  readFileSync(
    resolve(
      import.meta.dirname,
      "..",
      "..",
      "vectors",
      "pq-mldsa",
      "envelope",
      "vectors.json",
    ),
    "utf8",
  ),
) as { count: number; cases: Case[] };
const hex = (value: string): Uint8Array =>
  Uint8Array.from(Buffer.from(value, "hex"));
const keysOf = (item: { keys: string[] }): CoseKey[] =>
  item.keys.map((k) => parseCoseKey(hex(k)));
const strict = process.env.AAC_REQUIRE_MLDSA === "1";
const capable = await probeMlDsa();

afterEach(() => vi.restoreAllMocks());

it("reads the whole corpus", () => {
  expect(corpus.count).toBe(corpus.cases.length);
  expect(corpus.count).toBeGreaterThan(0);
});

if (strict)
  it("required ML-DSA runtime: probe succeeds and every positive verifies", async () => {
    expect(
      capable,
      "this job must run on a runtime with WebCrypto ML-DSA",
    ).toBe(true);
    expect(mldsaAvailable()).toBe(true);
    const positives = corpus.cases.filter((item) => item.expected.ok);
    expect(
      positives.map((item) => item.expected.alg).sort((a, b) => a! - b!),
    ).toEqual([-50, -50, -49, -8]);
    expect(positives.map((item) => item.name)).toContain("mldsa87-cnsa-valid");
    for (const item of positives) {
      const result = await verifyProducerEnvelope(
        item.capsule_id,
        hex(item.envelope),
        keysOf(item),
      );
      expect(result.ok, item.name).toBe(true);
      expect(result.signatureNotChecked, item.name).toBeUndefined();
    }
    const tampered = corpus.cases.find((item) =>
      item.expected.finding_codes.includes("envelope_signature_invalid"),
    );
    expect(tampered, "the corpus has a bad-signature case").toBeDefined();
    const bad = await verifyProducerEnvelope(
      tampered!.capsule_id,
      hex(tampered!.envelope),
      keysOf(tampered!),
    );
    expect(bad.findings.map((f) => f.code)).toEqual([
      "envelope_signature_invalid",
    ]);
  });

describe("pq-mldsa envelope vectors", () => {
  for (const item of corpus.cases)
    it(item.name, async () => {
      const result = await verifyProducerEnvelope(
        item.capsule_id,
        hex(item.envelope),
        keysOf(item),
      );
      const codes = result.findings.map((finding) => finding.code);
      // Exactly the cases that reach the ML-DSA signature check are "not
      // checked" where the runtime has no ML-DSA: the three ML-DSA positives
      // and the same-length bad signature. A truncated signature, a key
      // mismatch and every other negative fail before any crypto runs.
      const reachesCrypto =
        item.name.startsWith("mldsa") &&
        (item.expected.ok || item.name === "mldsa65-bad-signature");
      if (!capable && reachesCrypto) {
        expect(result.signatureNotChecked).toMatch(/no ML-DSA/);
        expect(strict).toBe(false);
        expect(result.ok).toBe(false);
        expect(codes).toEqual([]);
        expect(result.publicKey).toBeUndefined();
        return;
      }
      expect(result.signatureNotChecked).toBeUndefined();
      expect(result.ok).toBe(item.expected.ok);
      expect(codes).toEqual(item.expected.finding_codes);
      if (item.expected.ok) {
        expect(result.alg).toBe(item.expected.alg);
        expect(Buffer.from(result.publicKey!).toString("hex")).toBe(
          item.expected.public_key_hex,
        );
      } else {
        // As Go: no authenticated key and no verified algorithm on a failure.
        expect(result.publicKey).toBeUndefined();
        expect(result.alg).toBeUndefined();
      }
    });
});

describe("without candidate keys, as Go Verify", () => {
  for (const item of corpus.cases) {
    if (!["mldsa65-valid", "mldsa87-cnsa-valid"].includes(item.name)) continue;
    it(`${item.name} is unresolved, not invalid`, async () => {
      const result = await verifyProducerEnvelope(
        item.capsule_id,
        hex(item.envelope),
      );
      expect(result.findings.map((f) => f.code)).toEqual([
        "envelope_key_unresolved",
      ]);
    });
  }
  it("-8 still verifies", async () => {
    const item = corpus.cases.find(
      (c) => c.name === "ed25519-valid-with-keys",
    )!;
    expect(
      (await verifyProducerEnvelope(item.capsule_id, hex(item.envelope))).ok,
    ).toBe(true);
  });
});

// Node 22 has no ML-DSA, so the not-checked result is also simulated here: it
// holds on every runtime, the one with ML-DSA included.
describe("a runtime without WebCrypto ML-DSA", () => {
  const noMlDsa = () => {
    const real = globalThis.crypto.subtle.importKey.bind(
      globalThis.crypto.subtle,
    );
    vi.spyOn(globalThis.crypto.subtle, "importKey").mockImplementation(((
      format: string,
      ...rest: unknown[]
    ) =>
      format === "raw-public"
        ? Promise.reject(
            Object.assign(new Error("Unrecognized algorithm name"), {
              name: "NotSupportedError",
            }),
          )
        : (real as (...args: unknown[]) => Promise<CryptoKey>)(
            format,
            ...rest,
          )) as never);
  };
  for (const name of ["mldsa65-valid", "mldsa87-cnsa-valid"])
    it(`${name} is reported as not checked, with no finding`, async () => {
      const item = corpus.cases.find((c) => c.name === name)!;
      noMlDsa();
      const result = await verifyProducerEnvelope(
        item.capsule_id,
        hex(item.envelope),
        keysOf(item),
      );
      expect(result.ok).toBe(false);
      expect(result.findings).toEqual([]);
      expect(result.signatureNotChecked).toMatch(/no ML-DSA/);
      expect(result.alg).toBe(item.expected.alg);
    });
  it("-8 and the structural findings are unaffected", async () => {
    noMlDsa();
    const ed = corpus.cases.find((c) => c.name === "ed25519-valid-with-keys")!;
    expect(
      (
        await verifyProducerEnvelope(
          ed.capsule_id,
          hex(ed.envelope),
          keysOf(ed),
        )
      ).ok,
    ).toBe(true);
    for (const item of corpus.cases.filter(
      (c) =>
        !c.expected.ok &&
        c.expected.finding_codes[0] !== "envelope_signature_invalid",
    )) {
      const result = await verifyProducerEnvelope(
        item.capsule_id,
        hex(item.envelope),
        keysOf(item),
      );
      expect(
        result.findings.map((f) => f.code),
        item.name,
      ).toEqual(item.expected.finding_codes);
    }
  });
});

// vectors/pq-mldsa/record: the record-level verdict of every kid hash and
// key_id hash. A runtime with the digests but no WebCrypto ML-DSA grades
// exactly the authored cases "unchecked".
describe("pq-mldsa record vectors", () => {
  const records = JSON.parse(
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
  ) as {
    count: number;
    cases: {
      name: string;
      record: unknown;
      keys: string[];
      expected: { verdict: string };
    }[];
  };
  it("reads the whole corpus", () => {
    expect(records.count).toBe(16);
    expect(records.cases.length).toBe(16);
    const mldsa87 = records.cases.filter((c) => c.name.startsWith("mldsa87-"));
    expect(mldsa87.map((c) => c.expected.verdict).sort()).toEqual([
      ...Array<string>(4).fill("authored"),
      ...Array<string>(4).fill("invalid"),
    ]);
  });
  for (const item of records.cases)
    it(item.name, async () => {
      if (strict) expect(capable).toBe(true);
      const { verdict } = await verifyRecordSignature(
        item.record,
        keysOf(item),
      );
      const want = item.expected.verdict;
      expect(verdict).toBe(
        !capable && want === "authored" ? "unchecked" : want,
      );
    });
});
