// The pq-mldsa corpus through the JavaScript ML-DSA fallback in WebKit,
// Safari's engine. The browser entry is bundled as a page bundles it and the
// valid and forged ML-DSA-65 and ML-DSA-87 envelopes of the shared vectors run
// in the page: every valid one must pass and every forged one fail, and where
// WebCrypto cannot check ML-DSA the result must name the library as checker.
//
// Skipped when no WebKit is installed (`npx playwright-core install webkit`);
// AAC_REQUIRE_WEBKIT=1 turns that skip into a failure.
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { build } from "esbuild";
import { webkit, type Browser } from "playwright-core";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const tsRoot = resolve(import.meta.dirname, "..");
const executable = webkit.executablePath();
const installed = existsSync(executable);
const required = process.env.AAC_REQUIRE_WEBKIT === "1";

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
    resolve(tsRoot, "..", "vectors", "pq-mldsa", "envelope", "vectors.json"),
    "utf8",
  ),
) as { cases: Case[] };

/** The last byte of a hex string with its low bit flipped, as two hex digits. */
const flipLast = (hex: string): string =>
  (parseInt(hex.slice(-2), 16) ^ 1).toString(16).padStart(2, "0");

interface Outcome {
  name: string;
  ok: boolean;
  codes: string[];
  notChecked: string | null;
  publicKeyHex: string | null;
  alg: number | null;
  checker: string | null;
}

// Runs in the page: the bundle is global `EG`.
const runCorpus = async (args: {
  cases: Case[];
  refuseNative: boolean;
}): Promise<{ native: boolean; outcomes: Outcome[] }> => {
  const subtle = crypto.subtle as SubtleCrypto & {
    importKey: (...a: unknown[]) => Promise<CryptoKey>;
  };
  if (args.refuseNative) {
    // As Safari today: no raw ML-DSA public key import.
    const real = subtle.importKey.bind(subtle);
    subtle.importKey = ((format: string, ...rest: unknown[]) =>
      format === "raw-public"
        ? Promise.reject(
            Object.assign(new Error("unsupported"), {
              name: "NotSupportedError",
            }),
          )
        : real(format, ...rest)) as never;
  }
  let native = true;
  try {
    await subtle.importKey(
      "raw-public",
      new Uint8Array(1952),
      { name: "ML-DSA-65" },
      false,
      ["verify"],
    );
  } catch (error) {
    native = (error as Error).name === "DataError";
  }
  const bytes = (hex: string): Uint8Array =>
    Uint8Array.from(hex.match(/../g)!.map((b) => parseInt(b, 16)));
  const hexOf = (b: Uint8Array): string =>
    Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  const outcomes: Outcome[] = [];
  for (const item of args.cases) {
    const result = await EG.verifyProducerEnvelope(
      item.capsule_id,
      bytes(item.envelope),
      item.keys.map((k) => EG.parseCoseKey(bytes(k))),
    );
    outcomes.push({
      name: item.name,
      ok: result.ok,
      codes: result.findings.map((f: { code: string }) => f.code),
      notChecked: result.signatureNotChecked ?? null,
      publicKeyHex: result.publicKey ? hexOf(result.publicKey) : null,
      alg: result.alg ?? null,
      checker: result.checker ?? null,
    });
  }
  return { native, outcomes };
};
declare const EG: {
  verifyProducerEnvelope: (...a: unknown[]) => Promise<{
    ok: boolean;
    findings: { code: string }[];
    signatureNotChecked?: string;
    publicKey?: Uint8Array;
    alg?: number;
    checker?: string;
  }>;
  parseCoseKey: (b: Uint8Array) => unknown;
};

if (required)
  it("WebKit is installed", () => {
    expect(installed, `no WebKit at ${executable}`).toBe(true);
  });

describe.skipIf(!installed)("the ML-DSA fallback in WebKit", () => {
  let browser: Browser;
  let source: string;

  beforeAll(async () => {
    const bundle = await build({
      entryPoints: [resolve(tsRoot, "src", "browser.ts")],
      bundle: true,
      format: "iife",
      globalName: "EG",
      platform: "browser",
      write: false,
    });
    source = bundle.outputFiles[0]!.text;
    browser = await webkit.launch();
  }, 120_000);
  afterAll(async () => {
    await browser?.close();
  });

  for (const refuseNative of [true, false])
    it(
      refuseNative
        ? "with WebCrypto ML-DSA refused, the library checks every case"
        : "as WebKit runs, valid passes and forged fails",
      async () => {
        const page = await browser.newPage();
        try {
          // localhost is a secure context, so the page has SubtleCrypto; the
          // route serves it without a server.
          await page.route("http://localhost/", (route) =>
            route.fulfill({
              contentType: "text/html",
              body: "<!doctype html><html></html>",
            }),
          );
          await page.goto("http://localhost/");
          await page.addScriptTag({ content: source });
          const { native, outcomes } = await page.evaluate(runCorpus, {
            cases: corpus.cases,
            refuseNative,
          });
          if (refuseNative) expect(native).toBe(false);
          expect(outcomes).toHaveLength(corpus.cases.length);
          for (const item of corpus.cases) {
            const got = outcomes.find((o) => o.name === item.name)!;
            expect(got.notChecked, item.name).toBeNull();
            expect(got.ok, item.name).toBe(item.expected.ok);
            expect(got.codes, item.name).toEqual(item.expected.finding_codes);
            if (item.expected.ok) {
              expect(got.publicKeyHex, item.name).toBe(
                item.expected.public_key_hex,
              );
              expect(got.alg, item.name).toBe(item.expected.alg);
              if (item.name.startsWith("mldsa"))
                expect(got.checker, item.name).toBe(
                  native ? "webcrypto" : "noble-post-quantum",
                );
            }
          }
          // The corpus has one forged ML-DSA-65 case and no forged ML-DSA-87
          // one: flip the last signature bit of each valid ML-DSA envelope.
          const tampered = corpus.cases
            .filter((c) => c.expected.ok && c.name.startsWith("mldsa"))
            .map((c) => ({
              ...c,
              name: `${c.name}-forged`,
              envelope: c.envelope.slice(0, -2) + flipLast(c.envelope),
              expected: {
                ...c.expected,
                ok: false,
                finding_codes: ["envelope_signature_invalid"],
              },
            }));
          const second = await page.evaluate(runCorpus, {
            cases: tampered,
            refuseNative,
          });
          expect(tampered.map((c) => c.expected.alg)).toContain(-50);
          for (const item of tampered) {
            const got = second.outcomes.find((o) => o.name === item.name)!;
            expect(got.notChecked, item.name).toBeNull();
            expect(got.ok, item.name).toBe(false);
            expect(got.codes, item.name).toEqual([
              "envelope_signature_invalid",
            ]);
          }
          const forged = outcomes.find(
            (o) => o.name === "mldsa65-bad-signature",
          )!;
          expect(forged.codes).toEqual(["envelope_signature_invalid"]);
        } finally {
          await page.close();
        }
      },
      120_000,
    );
});
