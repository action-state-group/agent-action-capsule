// vectors/evidence-request/history-card-mldsa.json against
// checkHistoryCard2WithKeys: history cards whose checkpoints are signed with
// Ed25519 (-8, -19), ML-DSA-65 (-49) or ML-DSA-87 (-50), checked under trusted
// keys per log. The cards are written once by the Rust crate.
//
// Every case must give the vector's finding wherever the runtime can check
// ML-DSA, by WebCrypto or by the JavaScript fallback. A runtime with neither
// must reject a card that reaches an ML-DSA check with SignatureNotChecked,
// never resolve it as valid. AAC_REQUIRE_MLDSA=1 (the required ML-DSA CI job)
// fails unless the runtime has native WebCrypto ML-DSA.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { SignatureNotChecked } from "../src/cosekey.js";
import {
  checkHistoryCard2,
  checkHistoryCard2WithKeys,
} from "../src/history-card.js";
import { probeMlDsa, probeMlDsaNative } from "../src/json.js";
import { fallback } from "./helpers/mldsa-fallback.js";

vi.mock("@noble/post-quantum/ml-dsa.js", async () =>
  (await import("./helpers/mldsa-fallback.js")).mockNoble(),
);

const VECTORS = resolve(
  import.meta.dirname,
  "..",
  "..",
  "vectors",
  "evidence-request",
);
interface Case {
  id: string;
  alg: number;
  card: unknown;
  anchor: string;
  trusted: { log_id: string; key: string }[];
  log_keys?: string[];
  expect: string | null;
  expect_unkeyed?: string | null;
}
const corpus = JSON.parse(
  readFileSync(resolve(VECTORS, "history-card-mldsa.json"), "utf8"),
) as {
  draft: string;
  count: number;
  keys: Record<string, string>;
  cases: Case[];
};
const hex = (value: string): Uint8Array =>
  Uint8Array.from(Buffer.from(value, "hex"));
const keysOf = (c: Case) =>
  c.trusted.map((t) => ({
    logId: t.log_id,
    publicKey: hex(corpus.keys[t.key]!),
  }));

const strict = process.env.AAC_REQUIRE_MLDSA === "1";
const native = await probeMlDsaNative();
const canVerify = await probeMlDsa();

afterEach(() => {
  vi.restoreAllMocks();
  fallback.mode = "real";
});

/** A runtime with neither WebCrypto ML-DSA nor the fallback. */
function noMlDsa(): void {
  fallback.mode = "unloadable";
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
}

describe("history-card-mldsa.json", () => {
  it("is the -03 corpus and covers every algorithm", () => {
    expect(corpus.draft).toBe("draft-mih-agent-evidence-request-03");
    expect(corpus.count).toBe(corpus.cases.length);
    expect(
      new Set(corpus.cases.filter((c) => c.expect === null).map((c) => c.alg)),
    ).toEqual(new Set([-8, -19, -49, -50]));
    const invalid = new Set(
      corpus.cases.filter((c) => c.expect !== null).map((c) => c.id),
    );
    for (const name of [
      "kid-swap",
      "kid-wrong-form",
      "crit",
      "wrong-key",
      "other-log-only",
      "no-keys",
      "changed-signature",
    ])
      for (const alg of [49, 50])
        expect(invalid).toContain(`alg-${alg}-${name}`);
    for (const id of [
      "alg-unknown-es256",
      "alg-mldsa65-signature-under-mldsa87",
      "alg-8-iss-not-text",
      "alg-49-sub-not-text",
    ])
      expect(invalid).toContain(id);
  });

  it.runIf(strict)("has native ML-DSA in the required job", () => {
    expect(native).toBe(true);
  });

  for (const c of corpus.cases) {
    it(`${c.id}: keyed`, async () => {
      if ((c.alg === -49 || c.alg === -50) && !canVerify) {
        // With no ML-DSA verifier a card that reaches the signature check is
        // never valid: it rejects, and one rejected before that check is
        // still checkpoint_invalid.
        try {
          const got = await checkHistoryCard2WithKeys(
            c.card,
            c.anchor,
            keysOf(c),
          );
          expect(got).not.toBeNull();
          expect(got).toBe(c.expect);
        } catch (error) {
          expect(error).toBeInstanceOf(SignatureNotChecked);
        }
        return;
      }
      expect(await checkHistoryCard2WithKeys(c.card, c.anchor, keysOf(c))).toBe(
        c.expect,
      );
    });
    if (c.log_keys !== undefined)
      it(`${c.id}: the Ed25519-only entry point is unchanged`, async () => {
        expect(await checkHistoryCard2(c.card, c.anchor, c.log_keys!)).toBe(
          c.expect_unkeyed,
        );
      });
  }

  it("reads history-card-2.json as the unkeyed check does", async () => {
    const old = JSON.parse(
      readFileSync(resolve(VECTORS, "history-card-2.json"), "utf8"),
    ) as {
      log_keys: string[];
      cases: { id: string; card: unknown; anchor: string }[];
    };
    const keys = old.log_keys.map((k) => ({
      logId: "https://log.example",
      publicKey: hex(k),
    }));
    let valid = 0;
    for (const c of old.cases) {
      const want = await checkHistoryCard2(c.card, c.anchor, old.log_keys);
      expect(
        await checkHistoryCard2WithKeys(c.card, c.anchor, keys),
        c.id,
      ).toBe(want);
      if (want === null) valid++;
    }
    expect(valid).toBeGreaterThan(0);
  });

  it("snapshots the caller's keys before the first await", async () => {
    const c = corpus.cases.find((x) => x.id === "alg-8-legacy-writer")!;
    const keys = keysOf(c);
    const pending = checkHistoryCard2WithKeys(c.card, c.anchor, keys);
    keys[0]!.publicKey.fill(0);
    keys.length = 0;
    expect(await pending).toBeNull();
  });

  it.runIf(canVerify)(
    "a runtime with no ML-DSA verifier is not a valid card",
    async () => {
      const c = corpus.cases.find((x) => x.id === "alg-49-legacy-writer")!;
      noMlDsa();
      await expect(
        checkHistoryCard2WithKeys(c.card, c.anchor, keysOf(c)),
      ).rejects.toBeInstanceOf(SignatureNotChecked);
      // Nothing reaches an ML-DSA check for an Ed25519 card or an untrusted key.
      const ed = corpus.cases.find((x) => x.id === "alg-8-legacy-writer")!;
      expect(
        await checkHistoryCard2WithKeys(ed.card, ed.anchor, keysOf(ed)),
      ).toBe(null);
      const none = corpus.cases.find((x) => x.id === "alg-49-no-keys")!;
      expect(
        await checkHistoryCard2WithKeys(none.card, none.anchor, keysOf(none)),
      ).toBe("checkpoint_invalid");
    },
  );

  it.runIf(canVerify && !native)(
    "verifies through the JavaScript fallback when WebCrypto lacks ML-DSA",
    async () => {
      const c = corpus.cases.find((x) => x.id === "alg-50-legacy-writer")!;
      expect(await checkHistoryCard2WithKeys(c.card, c.anchor, keysOf(c))).toBe(
        null,
      );
    },
  );
});
