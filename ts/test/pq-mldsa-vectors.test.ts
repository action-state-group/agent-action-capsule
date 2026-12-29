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
import { generateKeyPairSync, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  buildEvidenceBundle,
  buildUnprovenBundle,
  buildVerifiedBundleContext,
  verifyBundle,
} from "../src/bundle.js";
import { composedDigest, verifyComposed } from "../src/composed.js";
import { coseKeyThumbprint } from "../src/cosekey.js";
import { mldsaAvailable, probeMlDsa, probeMlDsaNative } from "../src/json.js";
import { fallback } from "./helpers/mldsa-fallback.js";
import { verifySettlements } from "../src/settlement.js";
import {
  CONTENT_TYPE,
  encodeProducerEnvelope,
  producerEnvelopeSigningBytes,
} from "../src/producer-envelope-wire.js";
import {
  parseCoseKey,
  verifyProducerEnvelope,
  verifyRecordSignature,
  type CoseKey,
} from "../src/producer-envelope-verification.js";
import { pageModel } from "./helpers/page-model.js";
import { capsule, makeLog, Records } from "./producer-log.js";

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
// Native WebCrypto ML-DSA gates the tests that sign with node:crypto and the
// required CI job; the fallback is exercised on its own below.
const capable = await probeMlDsaNative();
// Either path: WebCrypto or the JavaScript fallback.
const canVerify = await probeMlDsa();

vi.mock("@noble/post-quantum/ml-dsa.js", async () =>
  (await import("./helpers/mldsa-fallback.js")).mockNoble(),
);

afterEach(() => {
  vi.restoreAllMocks();
  fallback.mode = "real";
});

/** Simulate a runtime with neither WebCrypto ML-DSA nor the fallback until the mocks are restored. */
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

/** An ML-DSA Producer Envelope over `id` from a fresh key. */
async function mldsaSign(
  id: string,
  alg: -49 | -50,
  hash: "SHA-256" | "SHA-384" = "SHA-256",
) {
  const { publicKey, privateKey } = generateKeyPairSync(
    (alg === -49 ? "ml-dsa-65" : "ml-dsa-87") as never,
  );
  const jwk = publicKey.export({ format: "jwk" }) as { pub: string };
  const key: CoseKey = {
    kty: 7,
    alg,
    crv: 0,
    pub: Uint8Array.from(Buffer.from(jwk.pub, "base64url")),
  };
  const kid = (await coseKeyThumbprint(key, hash))!;
  // {1: alg, 3: content type, 4: kid}
  const protectedBytes = Uint8Array.from([
    0xa3,
    0x01,
    0x38,
    -alg - 1,
    0x03,
    0x78,
    CONTENT_TYPE.length,
    ...Buffer.from(CONTENT_TYPE),
    0x04,
    0x58,
    kid.length,
    ...kid,
  ]);
  const payload = hex(id);
  const signature = sign(
    null,
    producerEnvelopeSigningBytes(protectedBytes, payload),
    privateKey,
  );
  const envelope = encodeProducerEnvelope(protectedBytes, payload, signature);
  return { envelope, key, kid: Buffer.from(kid).toString("hex") };
}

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
      if (!canVerify && reachesCrypto) {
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

// The corpus through the JavaScript fallback alone: WebCrypto ML-DSA is made
// to refuse (as Safari and Node 22 do), so every case reaching the signature
// check goes to @noble/post-quantum and must answer exactly as the native path.
describe("the JavaScript ML-DSA fallback", () => {
  const refuseNative = (): void => {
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
  for (const item of corpus.cases)
    it(`${item.name} answers as the native path`, async () => {
      refuseNative();
      const result = await verifyProducerEnvelope(
        item.capsule_id,
        hex(item.envelope),
        keysOf(item),
      );
      expect(result.signatureNotChecked).toBeUndefined();
      expect(result.ok).toBe(item.expected.ok);
      expect(result.findings.map((f) => f.code)).toEqual(
        item.expected.finding_codes,
      );
      const reachesCrypto =
        item.name.startsWith("mldsa") &&
        (item.expected.ok || item.name === "mldsa65-bad-signature");
      if (reachesCrypto && item.expected.ok)
        expect(result.checker).toBe("noble-post-quantum");
      if (item.expected.ok)
        expect(Buffer.from(result.publicKey!).toString("hex")).toBe(
          item.expected.public_key_hex,
        );
    });
  it("a forged signature is invalid, not unchecked", async () => {
    refuseNative();
    const item = corpus.cases.find((c) => c.name === "mldsa65-bad-signature")!;
    const result = await verifyProducerEnvelope(
      item.capsule_id,
      hex(item.envelope),
      keysOf(item),
    );
    expect(result.findings.map((f) => f.code)).toEqual([
      "envelope_signature_invalid",
    ]);
    expect(result.signatureNotChecked).toBeUndefined();
    expect(result.checker).toBe("noble-post-quantum");
  });
  it("a forged ML-DSA-87 signature is invalid, not unchecked", async () => {
    refuseNative();
    const item = corpus.cases.find((c) => c.name === "mldsa87-valid")!;
    // The signature is the last bstr of the envelope: flip its last bit.
    const forged = hex(item.envelope);
    forged[forged.length - 1]! ^= 1;
    const result = await verifyProducerEnvelope(
      item.capsule_id,
      forged,
      keysOf(item),
    );
    expect(result.findings.map((f) => f.code)).toEqual([
      "envelope_signature_invalid",
    ]);
    expect(result.checker).toBe("noble-post-quantum");
  });
  it("a signature checked with no SubtleCrypto at all goes through the library", async () => {
    vi.stubGlobal("crypto", { subtle: undefined });
    try {
      const item = corpus.cases.find((c) => c.name === "mldsa87-cnsa-valid")!;
      const result = await verifyProducerEnvelope(
        item.capsule_id,
        hex(item.envelope),
        keysOf(item),
      );
      // The CNSA kid is a SHA-384 thumbprint, which needs SubtleCrypto: that
      // stays "not checked", and the library is never asked.
      expect(result.ok || result.signatureNotChecked !== undefined).toBe(true);
      const sha256 = corpus.cases.find((c) => c.name === "mldsa65-valid")!;
      const good = await verifyProducerEnvelope(
        sha256.capsule_id,
        hex(sha256.envelope),
        keysOf(sha256),
      );
      expect(good.ok).toBe(true);
      expect(good.checker).toBe("noble-post-quantum");
    } finally {
      vi.unstubAllGlobals();
    }
  });
  it("a library that cannot load leaves the signature not checked, never verified", async () => {
    refuseNative();
    fallback.mode = "unloadable";
    const item = corpus.cases.find((c) => c.name === "mldsa65-valid")!;
    const result = await verifyProducerEnvelope(
      item.capsule_id,
      hex(item.envelope),
      keysOf(item),
    );
    expect(result.ok).toBe(false);
    expect(result.findings).toEqual([]);
    expect(result.signatureNotChecked).toMatch(/could not be loaded/);
  });
  it("the probe counts the library only while it loads", async () => {
    // A SubtleCrypto of its own (the probe caches per instance) with no ML-DSA.
    const noNative = {
      importKey: () =>
        Promise.reject(
          Object.assign(new Error("no"), { name: "NotSupportedError" }),
        ),
    };
    vi.stubGlobal("crypto", { subtle: noNative });
    try {
      expect(await probeMlDsaNative()).toBe(false);
      expect(await probeMlDsa()).toBe(true);
      expect(mldsaAvailable()).toBe(true);
      fallback.mode = "unloadable";
      expect(await probeMlDsa()).toBe(false);
      expect(mldsaAvailable()).toBe(false);
      // A failure is not final: the library loads again once it can.
      fallback.mode = "real";
      expect(await probeMlDsa()).toBe(true);
      expect(mldsaAvailable()).toBe(true);
    } finally {
      vi.unstubAllGlobals();
    }
  });
  it("a library that throws leaves the signature not checked, never invalid", async () => {
    refuseNative();
    fallback.mode = "throws";
    for (const name of ["mldsa65-valid", "mldsa65-bad-signature"]) {
      const item = corpus.cases.find((c) => c.name === name)!;
      const result = await verifyProducerEnvelope(
        item.capsule_id,
        hex(item.envelope),
        keysOf(item),
      );
      expect(result.ok, name).toBe(false);
      expect(result.findings, name).toEqual([]);
      expect(result.signatureNotChecked, name).toMatch(/verifier failed/);
    }
  });
  it.skipIf(!capable)("WebCrypto goes first where it can check", async () => {
    // A library that would throw is never called when WebCrypto answers.
    fallback.mode = "throws";
    const item = corpus.cases.find((c) => c.name === "mldsa65-valid")!;
    const result = await verifyProducerEnvelope(
      item.capsule_id,
      hex(item.envelope),
      keysOf(item),
    );
    expect(result.ok).toBe(true);
    expect(result.checker).toBe("webcrypto");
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
      expected: { verdict: string; without_mldsa?: string };
    }[];
  };
  it("reads the whole corpus", () => {
    expect(records.count).toBe(23);
    expect(records.cases.length).toBe(23);
    const mldsa87 = records.cases.filter((c) =>
      /^mldsa87-kid-sha(256|384)-keyid-sha(256|384)-(signer|other)$/.test(
        c.name,
      ),
    );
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
        canVerify
          ? want
          : want === "authored"
            ? "unchecked"
            : (item.expected.without_mldsa ?? want),
      );
    });
});

// vectors/cnsa-sha384/envelope: this package does not implement the CNSA 2.0
// profile, so it refuses the SHA-384 content type (Signature algorithms), whatever
// Capsule ID it is given.
describe("cnsa-sha384 envelope vectors", () => {
  const envelopes = JSON.parse(
    readFileSync(
      resolve(
        import.meta.dirname,
        "..",
        "..",
        "vectors",
        "cnsa-sha384",
        "envelope",
        "vectors.json",
      ),
      "utf8",
    ),
  ) as {
    cases: {
      name: string;
      capsule_id: string;
      envelope: string;
      keys: string[];
    }[];
  };
  const codes = async (id: string, data: Uint8Array, keys: CoseKey[]) =>
    (await verifyProducerEnvelope(id, data, keys)).findings.map((f) => f.code);
  it("reads the whole corpus", () => {
    expect(envelopes.cases.length).toBe(8);
  });
  for (const item of envelopes.cases)
    it(item.name, async () => {
      expect(
        await codes(item.capsule_id, hex(item.envelope), keysOf(item)),
      ).toEqual([
        item.name === "sha384-under-sha256-content-type"
          ? "capsule_id_malformed"
          : "envelope_content_type_mismatch",
      ]);
    });
  it("refuses what is no such envelope for the Capsule ID", async () => {
    const item = envelopes.cases[0]!;
    const data = hex(item.envelope);
    const long = new Uint8Array(data.length + 70_000);
    long.set(data);
    for (const bad of [data.slice(0, -1), long])
      expect(await codes(item.capsule_id, bad, keysOf(item))).toEqual([
        "capsule_id_malformed",
      ]);
  });
});

// vectors/cnsa-sha384/record: this package does not implement the CNSA 2.0
// profile, so a signed record that declares a digest_alg is invalid.
describe("cnsa-sha384 record vectors", () => {
  const records = JSON.parse(
    readFileSync(
      resolve(
        import.meta.dirname,
        "..",
        "..",
        "vectors",
        "cnsa-sha384",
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
      expected: { without_profile: string };
    }[];
  };
  it("reads the whole corpus", () => {
    expect(records.count).toBe(18);
    expect(records.cases.length).toBe(18);
  });
  for (const item of records.cases)
    it(item.name, async () => {
      const { verdict } = await verifyRecordSignature(
        item.record,
        keysOf(item),
      );
      expect(verdict).toBe(item.expected.without_profile);
    });
});

// ML-DSA records through the Bundle and composed/v1 verifiers, with
// caller-supplied candidate keys (bundle -04; vectors/pq-mldsa/same-key).
type Json = Record<string, any>;
const readJson = (path: string): Json =>
  JSON.parse(
    readFileSync(
      resolve(import.meta.dirname, "..", "..", "vectors", path),
      "utf8",
    ),
  ) as Json;
const sameKey = readJson("pq-mldsa/same-key/vectors.json");
const AGREE = sameKey.cases[0] as Json;
const candidates = (item: Json): CoseKey[] =>
  (item.keys as string[]).map((k) => parseCoseKey(hex(k)));
const body = (): Json => structuredClone(AGREE.composed.members[0].bundle);
const member = (candidateKeys: readonly CoseKey[]) => (bundle: Json) =>
  verifyBundle(bundle, { candidateKeys });
const composed = (
  block: unknown,
  candidateKeys: readonly CoseKey[],
  options: Json = {},
) =>
  verifyComposed(block, member(candidateKeys), { ...options, candidateKeys });
const only = <T>(items: readonly T[] | undefined): T => {
  expect(items).toHaveLength(1);
  return items![0]!;
};

describe("pq-mldsa same-key vectors", () => {
  it("is complete, and its first case is the agreeing one", () => {
    expect(sameKey.cases).toHaveLength(6);
    expect(sameKey.count).toBe(6);
    expect(AGREE.id).toBe("same-key-sha256-sha384-agree");
  });

  it.runIf(capable).each(sameKey.cases as Json[])("$id", async (item) => {
    const got = await composed(item.composed, candidates(item));
    if (got.malformed) throw new Error(got.findings.join());
    const want = item.expect as Json;
    expect(got.composedDigest.recomputed).toBe(want.composed_digest);
    expect(got.composedDigest.matches).toBe(true);
    expect(
      got.members.map((m) => ({ id: m.id, body: m.body, digest: m.digest })),
    ).toEqual(want.members);
    expect(got.compositionClosure.status).toBe(want.composition_closure);
    expect(got.joins).toHaveLength(want.joins.length);
    got.joins.forEach((join, i) => {
      const w = want.joins[i];
      expect(join.members).toEqual(w.members);
      expect(join.declared).toBe(w.declared);
      expect(join.derived).toBe(w.derived);
      expect(join.result).toBe(w.result);
      expect(join.keySources ?? []).toEqual(w.key_sources ?? []);
      expect(join.keys ?? []).toEqual(w.keys ?? []);
    });
    (want.corroboration ?? []).forEach((w: Json, i: number) =>
      expect(got.corroboration[i]).toMatchObject(w),
    );
  });

  it.runIf(capable)("strict Bundle: a record needs its key", async () => {
    const result = await verifyBundle(body(), {
      strict: true,
      candidateKeys: candidates(AGREE),
    });
    expect(result.strict.records.map((r) => r.signature)).toEqual(["authored"]);
    expect(
      result.strict.claims.find((c) => c.name === "signatures")?.status,
    ).toBe("pass");
    // No key: unresolved, a check that could not run, never a pass.
    const without = await verifyBundle(body(), { strict: true });
    expect(without.strict.records.map((r) => r.signature)).toEqual([
      "unchecked",
    ]);
    expect(without.strict.verdict).toBe("INCOMPLETE");
    const required = await verifyBundle(body(), {
      strict: true,
      requireSignature: true,
    });
    expect(required.strict.verdict).toBe("INVALID");
  });

  it.runIf(capable)(
    "keys changed mid-verification have no effect",
    async () => {
      const keys = candidates(AGREE);
      const bundle = {
        ...body(),
        extensions: { "composed/v1": AGREE.composed },
      };
      const pending = [
        verifyBundle(bundle, { strict: true, candidateKeys: keys }),
        composed(AGREE.composed, keys),
      ] as const;
      for (const k of keys) k.pub.fill(0);
      keys.length = 0;
      const [result, direct] = await Promise.all(pending);
      expect(result.strict!.records[0]!.signature).toBe("authored");
      for (const block of [only(result.extensions).composed!, direct]) {
        if (block.malformed) throw new Error(block.findings.join());
        expect(only(block.joins).derived).toBe("agree");
      }
    },
  );

  it.runIf(capable)("composed/v1 inside a Bundle", async () => {
    const bundle = {
      ...body(),
      extensions: { "composed/v1": AGREE.composed },
    };
    const join = async (candidateKeys?: CoseKey[]) => {
      const result = await verifyBundle(
        bundle,
        candidateKeys ? { candidateKeys } : {},
      );
      const block = only(result.extensions).composed!;
      if (block.malformed) throw new Error(block.findings.join());
      return only(block.joins);
    };
    expect((await join(candidates(AGREE))).derived).toBe("agree");
    expect((await join()).result).toBe("not_derivable");
  });

  const context = async (bundle: unknown, candidateKeys?: CoseKey[]) =>
    buildVerifiedBundleContext(bundle, candidateKeys ? { candidateKeys } : {});

  it.runIf(capable)("context: a record and composed/v1 need keys", async () => {
    const bundle = {
      ...body(),
      extensions: { "composed/v1": AGREE.composed },
    };
    const keyed = await context(bundle, candidates(AGREE));
    expect(keyed.strict!.records[0]!.signature).toBe("authored");
    const without = await context(bundle);
    expect(without.strict!.records[0]!.signature).toBe("unchecked");
    for (const [result, join] of [
      [keyed, { derived: "agree" }],
      [without, { result: "not_derivable" }],
    ] as const) {
      const block = only(result.extensions).composed!;
      if (block.malformed) throw new Error(block.findings.join());
      expect(only(block.joins)).toMatchObject(join);
    }
  });

  it.runIf(capable)("context: an altered signature is invalid", async () => {
    const bundle = body();
    const record = bundle.records[0];
    const envelope = hex(record.signature);
    envelope[envelope.length - 1]! ^= 1;
    record.signature = Buffer.from(envelope).toString("hex");
    const result = await context(bundle, candidates(AGREE));
    expect(result.strict!.records[0]!.signature).toBe("invalid");
  });

  it.runIf(capable)(
    "context: keys changed after the call have no effect",
    async () => {
      const keys = candidates(AGREE);
      const pending = context(body(), keys);
      for (const k of keys) k.pub.fill(0);
      keys.length = 0;
      expect((await pending).strict!.records[0]!.signature).toBe("authored");
    },
  );

  it("context: no ML-DSA backend is unchecked, with its key", async () => {
    noMlDsa();
    const result = await context(body(), candidates(AGREE));
    const record = result.strict!.records[0]!;
    expect(record.signature).toBe("unchecked");
    expect(record.messages.join()).toContain("signature not checked");
  });

  it.runIf(capable)("an ML-DSA-65 record, and a bad signature", async () => {
    const bundle = body();
    const record = bundle.records[0];
    const { envelope, key, kid } = await mldsaSign(record.capsule_id, -49);
    record.signature = Buffer.from(envelope).toString("hex");
    record.key_id = kid;
    const block = structuredClone(AGREE.composed);
    const verify = async () => {
      for (const m of block.members) m.bundle = structuredClone(bundle);
      const strictResult = await verifyBundle(bundle, {
        strict: true,
        candidateKeys: [key],
      });
      const got = await composed(block, [key]);
      if (got.malformed) throw new Error(got.findings.join());
      return [
        strictResult.strict.records[0]!.signature,
        only(got.joins).derived,
      ];
    };
    expect(await verify()).toEqual(["authored", "agree"]);
    envelope[envelope.length - 1]! ^= 1;
    record.signature = Buffer.from(envelope).toString("hex");
    expect(await verify()).toEqual(["invalid", undefined]);
  });

  for (const [requireSignature, status, verdict] of [
    [false, "withheld", "INCOMPLETE"],
    [true, "fail", "INVALID"],
  ] as const)
    it(`an unchecked signature is never a pass (require: ${requireSignature})`, async () => {
      noMlDsa();
      const result = await verifyBundle(body(), {
        strict: true,
        requireSignature,
        candidateKeys: candidates(AGREE),
      });
      expect(result.strict.records[0]!.signature).toBe("unchecked");
      const claim = result.strict.claims.find((c) => c.name === "signatures")!;
      expect(claim.status).toBe(status);
      expect(claim.findings).toEqual([
        `producer_signature_unchecked:${body().records[0].capsule_id}`,
      ]);
      expect(result.strict.verdict).toBe(verdict);
      const got = await composed(AGREE.composed, candidates(AGREE));
      if (got.malformed) throw new Error(got.findings.join());
      expect(only(got.joins).result).toBe("not_derivable");
    });

  it("a wrong key never falls back to the checkpoint signer", async () => {
    const item = readJson("bundle/composed-key-source/vectors.json").cases.find(
      (c: Json) => c.id === "key-source-unsigned-logged-linked",
    ) as Json;
    const container = structuredClone(item.container);
    const block = container.extensions?.["composed/v1"] ?? container;
    const options = {
      controllerBindings: item.controller_bindings,
      bindingRevocations: item.binding_revocations,
    };
    const run = async (keys: CoseKey[]) => {
      const got = await composed(block, keys, options);
      if (got.malformed) throw new Error(got.findings.join());
      return only(got.joins);
    };
    expect((await run([])).keySources![0]!.source).toBe("log_checkpoint");
    const m = block.members.find((x: Json) => x.id === "responder-a");
    const root = m.bundle.records.find(
      (r: Json) => r.capsule_id === m.bundle.root,
    );
    // A well-formed ML-DSA-65 envelope naming a key the caller does not hold:
    // it fails at key selection, before any signature check.
    const kid = new Uint8Array(32);
    const protectedBytes = Uint8Array.from([
      0xa3,
      0x01,
      0x38,
      0x30,
      0x03,
      0x78,
      CONTENT_TYPE.length,
      ...Buffer.from(CONTENT_TYPE),
      0x04,
      0x58,
      0x20,
      ...kid,
    ]);
    root.signature = Buffer.from(
      encodeProducerEnvelope(
        protectedBytes,
        hex(root.capsule_id),
        new Uint8Array(3309),
      ),
    ).toString("hex");
    root.key_id = Buffer.from(kid).toString("hex");
    const join = await run(candidates(AGREE));
    expect(join.result).toBe("not_derivable");
    expect(join.keySources![0]!.source).toBe("none");
  });
});

describe("ML-DSA records through the Bundle producers", () => {
  const log = async (alg: -49 | -50, hash?: "SHA-256" | "SHA-384") => {
    const record = await capsule("pq");
    const id = record.capsule_id as string;
    const { envelope, key, kid } = await mldsaSign(id, alg, hash);
    const records = new Records();
    records.held.set(id, {
      capsule: new TextEncoder().encode(JSON.stringify(record)),
      producerEnvelope: envelope,
    });
    const signed = {
      ...record,
      signature: Buffer.from(envelope).toString("hex"),
      key_id: kid,
    };
    return { source: await makeLog([id], records), signed, key, id };
  };
  const signatures = async (bundle: unknown, key: CoseKey) =>
    (
      await verifyBundle(bundle, { strict: true, candidateKeys: [key] })
    ).strict.claims.find((c) => c.name === "signatures")?.status;

  // The page names each distinct kid once, and past two gives a count.
  it.runIf(capable)("the page lists two kids and counts the rest", async () => {
    const strict = JSON.parse(
      readFileSync(
        resolve(
          process.cwd(),
          "..",
          "vectors",
          "bundle",
          "strict",
          "vectors.json",
        ),
        "utf8",
      ),
    ) as {
      cases: { id: string; bundle: { records: Record<string, unknown>[] } }[];
    };
    const bundle = structuredClone(
      strict.cases.find(
        (c) => c.id === "incomplete-mldsa-record-key-unresolved",
      )!.bundle,
    );
    // Sign the two Ed25519 records with fresh ML-DSA keys instead: the
    // envelope is outside capsule_id, so only the signatures change.
    for (const record of bundle.records.slice(1)) {
      const { envelope, kid } = await mldsaSign(
        record.capsule_id as string,
        -49,
      );
      record.signature = Buffer.from(envelope).toString("hex");
      record.key_id = kid;
    }
    const [first, second] = bundle.records.map((r) => r.key_id as string);
    expect((await pageModel(bundle)).banner.detail).toContain(
      `the producer signatures of 3 of 3 records, because the keys their envelopes name (kid ${first}, ${second} and 1 more) were not given to this page (producer_signature_unchecked)`,
    );
  });

  // A record whose key IS given but whose ML-DSA signature cannot be checked
  // here (no WebCrypto ML-DSA) gets the browser-level reason, singular and
  // plural, not the missing-key one.
  it.runIf(capable).each([
    [1, "the producer signature of 1 of 3 records"],
    [3, "the producer signatures of 3 of 3 records"],
  ] as const)(
    "the page says this browser cannot check ML-DSA (%i signed)",
    async (signed, lead) => {
      const strictCases = readJson("bundle/strict/vectors.json") as {
        cases: { id: string; bundle: { records: Record<string, unknown>[] } }[];
      };
      const bundle = structuredClone(
        strictCases.cases.find(
          (c) => c.id === "incomplete-mldsa-record-key-unresolved",
        )!.bundle,
      );
      const keys: CoseKey[] = [];
      for (const record of bundle.records.slice(0, signed)) {
        const { envelope, key, kid } = await mldsaSign(
          record.capsule_id as string,
          -49,
        );
        record.signature = Buffer.from(envelope).toString("hex");
        record.key_id = kid;
        keys.push(key);
      }
      noMlDsa();
      const detail = (
        await pageModel(
          await buildVerifiedBundleContext(bundle, { candidateKeys: keys }),
        )
      ).banner.detail;
      expect(detail).toContain(
        `This page did not check ${lead}, because this browser cannot check ML-DSA signatures (producer_signature_unchecked).`,
      );
      expect(detail).not.toContain("no ML-DSA verifier");
    },
  );

  it.runIf(capable).each([
    [-49, "SHA-256"],
    [-50, "SHA-256"],
    [-50, "SHA-384"],
  ] as const)("%i with a %s kid builds with its key", async (alg, hash) => {
    const { source, signed, key, id } = await log(alg, hash);
    const built = await buildEvidenceBundle(source, {
      root: id,
      intervalFrom: 1,
      candidateKeys: [key],
    });
    expect(built.records).toEqual([signed]);
    expect(
      (await verifyBundle(built, { strict: true, candidateKeys: [key] })).strict
        .verdict,
    ).toBe("VALID");
    const unproven = await buildUnprovenBundle([signed], {
      root: id,
      candidateKeys: [key],
    });
    expect(unproven.records).toEqual([signed]);
    expect(await signatures(unproven, key)).toBe("pass");
  });

  it.runIf(capable).each([-49, -50] as const)(
    "%i: the log producer refuses it without its key; unproven carries it unchecked",
    async (alg) => {
      const { source, signed, key, id } = await log(alg);
      const other = (await mldsaSign(id, alg)).key;
      for (const candidateKeys of [[], [other]]) {
        await expect(
          buildEvidenceBundle(source, {
            root: id,
            intervalFrom: 1,
            candidateKeys,
          }),
        ).rejects.toThrow("producer envelope does not verify");
        // Carried unchecked: strict verification never counts it as a pass.
        const carried = await buildUnprovenBundle([signed], {
          root: id,
          candidateKeys,
        });
        const { strict } = await verifyBundle(carried, {
          strict: true,
          candidateKeys,
        });
        expect(strict.records.map((r) => r.signature)).toEqual(["unchecked"]);
        expect(strict.verdict).toBe("INCOMPLETE");
      }
      await expect(
        buildUnprovenBundle([{ ...signed, key_id: "00".repeat(32) }], {
          root: id,
          candidateKeys: [key],
        }),
      ).rejects.toThrow("producer_signature_invalid");
    },
  );

  it.runIf(capable)("without a backend it is never a pass", async () => {
    const { source, signed, key, id } = await log(-49);
    noMlDsa();
    await expect(
      buildEvidenceBundle(source, {
        root: id,
        intervalFrom: 1,
        candidateKeys: [key],
      }),
    ).rejects.toThrow("producer envelope does not verify");
    const unproven = await buildUnprovenBundle([signed], {
      root: id,
      candidateKeys: [key],
    });
    expect(unproven.records).toEqual([signed]);
    expect(await signatures(unproven, key)).toBe("withheld");
  });

  it.runIf(capable)(
    "keys changed after the call have no effect, and either thumbprint names a record's key",
    async () => {
      const { source, signed, key, id } = await log(-50, "SHA-384");
      const record = {
        ...signed,
        key_id: Buffer.from(
          (await coseKeyThumbprint(key, "SHA-256"))!,
        ).toString("hex"),
      };
      const keys = [{ ...key, pub: Uint8Array.from(key.pub) }];
      const pending = [
        buildEvidenceBundle(source, {
          root: id,
          intervalFrom: 1,
          candidateKeys: keys,
        }),
        buildUnprovenBundle([record], { root: id, candidateKeys: keys }),
      ] as const;
      keys[0]!.pub.fill(0);
      keys.length = 0;
      const [built, unproven] = await Promise.all(pending);
      expect(built.records).toEqual([signed]);
      expect(unproven.records).toEqual([record]);
    },
  );
});

// vectors/settlement/mldsa-cases.json: the settlement check over
// ML-DSA legs, the same cases Go, Python and Rust run.
describe("settlement over ML-DSA legs", () => {
  interface SettlementCase {
    id: string;
    capsules: Record<string, unknown>[];
    labels: Record<string, string>;
    keys: string[];
    key_policy: Record<string, string[]> | null;
    expect: Record<string, unknown>;
    expect_without_mldsa?: Record<string, unknown>;
  }
  const { cases } = JSON.parse(
    readFileSync(
      resolve(
        import.meta.dirname,
        "..",
        "..",
        "vectors",
        "settlement",
        "mldsa-cases.json",
      ),
      "utf8",
    ),
  ) as { cases: SettlementCase[] };
  const find = (id: string) => cases.find((c) => c.id === id)!;

  /** The report in the cases' form: Capsule IDs replaced by labels. */
  async function observed(item: SettlementCase) {
    const report = await verifySettlements(item.capsules, {
      keys: keysOf(item),
      ...(item.key_policy === null ? {} : { keyPolicy: item.key_policy }),
    });
    const label = (id: unknown) => item.labels[id as string];
    return {
      conforming: report.conforming,
      failures: report.failures.map((f) => ({
        records: f.records.map(label),
        code: f.code,
      })),
      settlements: report.settlements.map((s) => {
        const out: Record<string, unknown> = {
          payment_state: s.paymentState,
          delivery_state: s.deliveryState,
          terms: label(s.terms),
        };
        if (s.agreedStatus !== undefined) out.agreed_status = s.agreedStatus;
        if (s.termsAmount !== undefined) out.terms_amount = s.termsAmount;
        if (s.differs !== undefined) out.differs = s.differs;
        return out;
      }),
      keys: Object.entries(report.keys)
        .map(([rid, key]) => {
          // The record id is "<capsule_id>:<key>"; callers look it up whole.
          const cid = rid.split(":")[0];
          expect(rid).toBe(`${cid}:${key}`);
          return `${label(cid)}:${key}`;
        })
        .sort(),
    };
  }

  it.runIf(capable)("gives every case's result", async () => {
    expect(cases.length).toBeGreaterThan(0);
    for (const item of cases)
      expect(await observed(item), item.id).toEqual(item.expect);
  });

  // Where the runtime has no ML-DSA these run unmocked too.
  it("reports legs it cannot check as unchecked, never paid", async () => {
    noMlDsa();
    const without = cases.filter((c) => c.expect_without_mldsa !== undefined);
    expect(without.length).toBeGreaterThan(0);
    for (const item of without)
      expect(await observed(item), item.id).toEqual(item.expect_without_mldsa);
  });

  it("leaves an ML-DSA leg unresolved with no keys", async () => {
    const report = await verifySettlements(find("mldsa65-agreed").capsules);
    expect(report.failures.map((f) => f.code)).toEqual(
      Array(3).fill("envelope_key_unresolved"),
    );
    expect(report.settlements).toEqual([]);
    expect(report.keys).toEqual({});
  });

  it.runIf(capable)(
    "reads the caller's keys before its first await",
    async () => {
      const item = find("mldsa65-agreed");
      const keys = keysOf(item);
      const pending = verifySettlements(item.capsules, { keys });
      for (const key of keys) key.pub.fill(0);
      keys.length = 0;
      expect((await pending).conforming).toBe(true);
    },
  );
});
