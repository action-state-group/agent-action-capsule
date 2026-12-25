// Every case of vectors/bundle/record-keys/ is read as it states.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  bundleDigest,
  buildVerificationPageModel,
  buildVerifiedBundleContext,
  bundleProducerKeys,
  classifyCountersignatures,
  parseCoseKey,
  RECORD_KEY_SOURCE_NOTES,
  verificationCheckWords,
  verifyBundle,
  type RecordSignatureVerdict,
} from "../src/index.js";

const DIR = resolve(__dirname, "../../vectors/bundle/record-keys");

interface Case {
  id: string;
  bundle: Record<string, unknown>;
  caller_keys: string[];
  expect: {
    producer_signature: "verified" | "not checked" | "does not verify";
    key_source?: "caller" | "bundle";
    malformed_block: boolean;
    ignored: { index: number; reason: string }[];
    stamp?: "not independent" | "unresolved signer" | "invalid";
    /** Stated instead for a Bundle of several records. */
    records?: {
      producer_signature: "verified" | "not checked" | "does not verify";
      key_source?: "caller" | "bundle";
    }[];
  };
  producer_signature_without_kind: Case["expect"]["producer_signature"];
}

const corpus = JSON.parse(
  readFileSync(resolve(DIR, "vectors.json"), "utf8"),
) as { count: number; cases: Case[] };

const VERDICT: Record<
  Case["expect"]["producer_signature"],
  RecordSignatureVerdict
> = {
  verified: "authored",
  "not checked": "unchecked",
  "does not verify": "invalid",
};
const STAMP = {
  "not independent": "not_independent",
  "unresolved signer": "unresolved_signer",
  invalid: "invalid",
} as const;

const fromHex = (hex: string): Uint8Array =>
  Uint8Array.from(hex.match(/../g)!, (pair) => parseInt(pair, 16));

describe("record-keys/v1 on the verification page", () => {
  const named = (id: string) => corpus.cases.find((c) => c.id === id)!;
  const page = async (c: Case) => {
    const context = await buildVerifiedBundleContext(c.bundle, {
      candidateKeys: c.caller_keys.map((k) => parseCoseKey(fromHex(k))),
    });
    return buildVerificationPageModel(
      context.bundle,
      context.verification,
      undefined,
      context.strict ? { strict: context.strict } : {},
    );
  };

  for (const source of ["caller", "bundle"] as const)
    it(`says a signature verified under the ${source}'s key`, async () => {
      const c = corpus.cases.find((x) => x.expect.key_source === source)!;
      const model = await page(c);
      expect(
        model.checkLists.recordKeySources?.map((entry) => entry.source),
      ).toEqual([source]);
      expect(
        verificationCheckWords("producer-signatures", "page", model.checkLists),
      ).toContain(RECORD_KEY_SOURCE_NOTES[source]);
    });

  it("names each record's source where they differ", () => {
    const words = verificationCheckWords("producer-signatures", "page", {
      page: ["producer-signatures"],
      failed: [],
      notChecked: [],
      passedWithoutCheckpoint: false,
      recordKeySources: [
        { capsuleId: "aa", source: "bundle" },
        { capsuleId: "bb", source: "caller" },
      ],
    });
    expect(words).toContain(`${RECORD_KEY_SOURCE_NOTES.caller} Records: bb.`);
    expect(words).toContain(`${RECORD_KEY_SOURCE_NOTES.bundle} Records: aa.`);
  });

  it("reports a block it applied as interpreted", async () => {
    const model = await page(named("carried-key"));
    expect(
      model.extensions.find((row) => row.id === "record-keys/v1")?.interpreter,
    ).toBe("record-keys");
  });
});

describe("record-keys/v1 vectors", () => {
  it("has the cases it counts", () => {
    expect(corpus.cases).toHaveLength(corpus.count);
    expect(corpus.count).toBeGreaterThan(0);
  });

  for (const c of corpus.cases) {
    it(c.id, async () => {
      const candidateKeys = c.caller_keys.map((k) => parseCoseKey(fromHex(k)));
      const { strict } = await verifyBundle(c.bundle, {
        strict: true,
        candidateKeys,
      });
      const want = c.expect.records ?? [c.expect];
      expect(strict.records.map((r) => r.signature)).toEqual(
        want.map((w) => VERDICT[w.producer_signature!]),
      );
      expect(strict.records.map((r) => r.keySource)).toEqual(
        want.map((w) => w.key_source),
      );
      expect(strict.recordKeys?.ignored ?? []).toEqual(c.expect.ignored);
      expect(strict.recordKeys?.malformedBlock ?? false).toBe(
        c.expect.malformed_block,
      );
      if (c.expect.stamp !== undefined) {
        const [stamp] = await classifyCountersignatures(
          c.bundle.countersignatures as unknown[],
          await bundleDigest(c.bundle as never),
          await bundleProducerKeys(c.bundle),
          undefined,
        );
        expect(stamp!.kind).toBe(STAMP[c.expect.stamp]);
      }

      const without = structuredClone(c.bundle);
      delete (without.extensions as Record<string, unknown> | undefined)?.[
        "record-keys/v1"
      ];
      const plain = await verifyBundle(without, {
        strict: true,
        candidateKeys,
      });
      expect(new Set(plain.strict.records.map((r) => r.signature))).toEqual(
        new Set([VERDICT[c.producer_signature_without_kind]]),
      );
      expect(plain.strict.recordKeys).toBeUndefined();
    });
  }
});
