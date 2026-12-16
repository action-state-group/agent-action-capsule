import {
  createHash,
  generateKeyPairSync,
  sign as nodeSign,
  type KeyObject,
} from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  coseKeyThumbprint,
  createEd25519Identity,
  parseCoseKey,
  signCapsuleId,
  verifyProducerEnvelope,
  verifyRecordSignature,
  type CoseKey,
} from "../src/index.js";
import { verifyWithKey } from "../src/cosekey.js";
import { probeMlDsaNative } from "../src/json.js";
import { fallback } from "./helpers/mldsa-fallback.js";
import {
  concat,
  encodeProducerEnvelope,
  hexToBytes,
  producerEnvelopeSigningBytes,
} from "../src/producer-envelope-wire.js";
import { jcs, sha256Hex } from "../src/json.js";

const root = resolve(
  import.meta.dirname,
  "..",
  "..",
  "vectors",
  "producer-envelope",
);
const manifest = JSON.parse(
  readFileSync(resolve(root, "vectors.json"), "utf8"),
) as { cases: Array<{ name: string }> };
describe("upstream Producer Envelope corpus", () => {
  for (const item of manifest.cases)
    it(item.name, async () => {
      const directory = resolve(root, item.name);
      const expected = JSON.parse(
        readFileSync(resolve(directory, "expected.json"), "utf8"),
      ) as {
        ok: boolean;
        finding_codes: string[];
        public_key_hex: string | null;
      };
      const result = await verifyProducerEnvelope(
        readFileSync(resolve(directory, "capsule_id.txt"), "utf8").trim(),
        readFileSync(resolve(directory, "envelope.cose")),
      );
      expect(result.ok).toBe(expected.ok);
      expect(result.findings.map((finding) => finding.code)).toEqual(
        expected.finding_codes,
      );
      expect(
        result.publicKey === undefined
          ? null
          : Buffer.from(result.publicKey).toString("hex"),
      ).toBe(expected.public_key_hex);
    });
});

it("verifies an envelope produced by the Node signing path", async () => {
  const capsuleId = "00".repeat(32);
  const identity = createEd25519Identity(new Uint8Array(32).fill(7));
  const envelope = signCapsuleId(capsuleId, identity);
  expect((await verifyProducerEnvelope(capsuleId, envelope)).ok).toBe(true);
});

vi.mock("@noble/post-quantum/ml-dsa.js", async () =>
  (await import("./helpers/mldsa-fallback.js")).mockNoble(),
);

// -- ML-DSA (-49, -50): candidate keys, thumbprint key_id, bounds, not-checked --

const capable = await probeMlDsaNative();
const mldsa = it.skipIf(!capable);
afterEach(() => {
  vi.restoreAllMocks();
  fallback.mode = "real";
});

const head = (major: number, n: number): Uint8Array =>
  n < 24
    ? Uint8Array.of((major << 5) | n)
    : n < 256
      ? Uint8Array.of((major << 5) | 24, n)
      : Uint8Array.of((major << 5) | 25, n >> 8, n & 255);
const cint = (n: number) => (n < 0 ? head(1, -1 - n) : head(0, n));
const cbytes = (b: Uint8Array) => concat(head(2, b.length), b);
const ctext = (t: string) =>
  concat(head(3, t.length), new TextEncoder().encode(t));
const CT = "application/agent-action-capsule-id";

interface Signer {
  readonly alg: number;
  readonly key: CoseKey;
  readonly priv: KeyObject;
}
function signer(alg: -49 | -50): Signer {
  // @types/node 22 predates ML-DSA key generation (Node 24.6) and raw-public export.
  const generate = generateKeyPairSync as unknown as (type: string) => {
    publicKey: { export(options: { format: string }): Uint8Array };
    privateKey: KeyObject;
  };
  const { publicKey, privateKey } = generate(
    alg === -49 ? "ml-dsa-65" : "ml-dsa-87",
  );
  const pub = new Uint8Array(publicKey.export({ format: "raw-public" }));
  return { alg, key: { kty: 7, alg, crv: 0, pub }, priv: privateKey };
}
/** A COSE_Key whose kty is `0x18 0x07`, a non-shortest encoding Go still accepts. */
function coseKeyBytes(key: CoseKey, wideKty: boolean): Uint8Array {
  return concat(
    Uint8Array.of(0xa3, 0x01),
    wideKty ? Uint8Array.of(0x18, 0x07) : Uint8Array.of(0x07),
    Uint8Array.of(0x03),
    cint(key.alg),
    Uint8Array.of(0x20),
    cbytes(key.pub),
  );
}
async function envelopeFor(
  s: Signer,
  capsuleId: string,
  opts: { hash?: "SHA-256" | "SHA-384"; extra?: Uint8Array } = {},
) {
  const kid = (await coseKeyThumbprint(s.key, opts.hash ?? "SHA-256"))!;
  const entries = [
    concat(Uint8Array.of(0x01), cint(s.alg)),
    concat(Uint8Array.of(0x03), ctext(CT)),
    concat(Uint8Array.of(0x04), cbytes(kid)),
  ];
  if (opts.extra) entries.push(opts.extra);
  const protectedBytes = concat(head(5, entries.length), ...entries);
  const payload = hexToBytes(capsuleId);
  const signature = new Uint8Array(
    nodeSign(
      null,
      producerEnvelopeSigningBytes(protectedBytes, payload),
      s.priv,
    ),
  );
  return {
    kid,
    envelope: encodeProducerEnvelope(protectedBytes, payload, signature),
  };
}
const id = "11".repeat(32);
const bytes1952 = () => new Uint8Array(1952);

describe("ML-DSA Producer Envelopes", () => {
  for (const [alg, hash] of [
    [-49, "SHA-256"],
    [-50, "SHA-256"],
    [-50, "SHA-384"],
  ] as const)
    mldsa(
      `alg ${alg} with a ${hash} kid verifies under its candidate`,
      async () => {
        const s = signer(alg);
        const { envelope, kid } = await envelopeFor(s, id, { hash });
        const result = await verifyProducerEnvelope(id, envelope, [s.key]);
        expect(result.ok).toBe(true);
        expect(result.alg).toBe(alg);
        expect(result.kid).toEqual(kid);
        expect(result.publicKey).toEqual(s.key.pub);
        expect(
          (await verifyProducerEnvelope(id, envelope)).findings.map(
            (f) => f.code,
          ),
        ).toEqual(["envelope_key_unresolved"]);
      },
    );
  mldsa(
    "a -49 envelope with a SHA-384 kid is envelope_kid_invalid",
    async () => {
      const s = signer(-49);
      const { envelope } = await envelopeFor(s, id, { hash: "SHA-384" });
      expect(
        (await verifyProducerEnvelope(id, envelope, [s.key])).findings.map(
          (f) => f.code,
        ),
      ).toEqual(["envelope_kid_invalid"]);
    },
  );
  mldsa(
    "a bad signature fails, and a candidate with the wrong alg is unresolved",
    async () => {
      const s = signer(-49);
      const { envelope } = await envelopeFor(s, id);
      const bad = Uint8Array.from(envelope);
      bad[bad.length - 1]! ^= 1;
      expect(
        (await verifyProducerEnvelope(id, bad, [s.key])).findings.map(
          (f) => f.code,
        ),
      ).toEqual(["envelope_signature_invalid"]);
      const other: CoseKey = { ...s.key, alg: -50 };
      expect(
        (await verifyProducerEnvelope(id, envelope, [other])).findings.map(
          (f) => f.code,
        ),
      ).toEqual(["envelope_key_unresolved"]);
    },
  );
  mldsa(
    "a candidate COSE_Key accepts a non-shortest integer, as Go does",
    async () => {
      const s = signer(-49);
      const wide = parseCoseKey(coseKeyBytes(s.key, true));
      expect(wide).toEqual(parseCoseKey(coseKeyBytes(s.key, false)));
      const { envelope } = await envelopeFor(s, id);
      expect((await verifyProducerEnvelope(id, envelope, [wide])).ok).toBe(
        true,
      );
    },
  );
  it("refuses what Go refuses in a COSE_Key: repeated keys, deep or wide containers, 64-bit overflow", () => {
    const pub = bytes1952();
    const base = (...extra: Uint8Array[]) =>
      concat(
        Uint8Array.of(
          0xa4,
          0x01,
          0x07,
          0x03,
          0x38,
          0x30,
          0x20,
          0x59,
          0x07,
          0xa0,
        ),
        pub,
        ...extra,
      );
    expect(parseCoseKey(base(Uint8Array.of(0x09, 0x01))).pub).toEqual(pub);
    const dupLabel = concat(
      Uint8Array.of(
        0xa4,
        0x01,
        0x01,
        0x01,
        0x07,
        0x03,
        0x38,
        0x30,
        0x20,
        0x59,
        0x07,
        0xa0,
      ),
      pub,
    );
    const bad = [
      dupLabel,
      base(Uint8Array.of(0x09, 0xa2, 0x01, 0x01, 0x01, 0x02)),
      base(Uint8Array.of(0x09, 0x91), new Uint8Array(17)),
      base(Uint8Array.of(0x09, 0x81, 0x81, 0x81, 0x81, 0x81, 0x00)),
    ];
    for (const key of bad) expect(() => parseCoseKey(key)).toThrow(TypeError);
  });
  it("reads 64-bit integers in an extension like Go, and tag chains to Go's depth", () => {
    const pub = bytes1952();
    const base = (...extra: Uint8Array[]) =>
      concat(
        Uint8Array.of(
          0xa4,
          0x01,
          0x07,
          0x03,
          0x38,
          0x30,
          0x20,
          0x59,
          0x07,
          0xa0,
        ),
        pub,
        ...extra,
      );
    const u64 = (hexDigits: string) =>
      concat(Uint8Array.of(0x09, 0x1b), hexToBytes(hexDigits));
    // 2^60 fits a signed 64-bit integer; 2^63 does not.
    expect(parseCoseKey(base(u64("1000000000000000"))).pub).toEqual(pub);
    expect(() => parseCoseKey(base(u64("8000000000000000")))).toThrow(
      TypeError,
    );
    const tags = (n: number) =>
      base(
        Uint8Array.of(0x09),
        Uint8Array.from({ length: n }, () => 0xc6),
        Uint8Array.of(0x00),
      );
    expect(parseCoseKey(tags(4)).pub).toEqual(pub);
    // A tag number is any 64-bit value (2^60 here), not a length.
    expect(
      parseCoseKey(
        base(
          Uint8Array.of(0x09, 0xdb),
          hexToBytes("1000000000000000"),
          Uint8Array.of(0x00),
        ),
      ).pub,
    ).toEqual(pub);
    expect(() => parseCoseKey(tags(5))).toThrow(TypeError);
    expect(() => parseCoseKey(tags(5000))).toThrow(TypeError);
  });
  it("skips a candidate whose key type has no thumbprint instead of stopping", async () => {
    const odd: CoseKey = { kty: 99, alg: -49, crv: 0, pub: new Uint8Array() };
    const { selectKey } = await import("../src/cosekey.js");
    expect(await selectKey(new Uint8Array(32), [odd])).toEqual({
      found: false,
    });
  });
  it("refuses unreadable and private COSE_Keys", () => {
    const x = new Uint8Array(32);
    for (const bad of [
      new Uint8Array(),
      Uint8Array.of(0xa0),
      Uint8Array.of(0xbf, 0xff),
      concat(
        Uint8Array.of(0xa4, 0x01, 0x01, 0x20, 0x06, 0x21),
        cbytes(x),
        Uint8Array.of(0x23),
        cbytes(x),
      ),
    ])
      expect(() => parseCoseKey(bad)).toThrow(TypeError);
  });
  mldsa("the size bound is 8192 bytes", async () => {
    const s = signer(-49);
    const { envelope } = await envelopeFor(s, id);
    const pad = (n: number) =>
      concat(envelope, new Uint8Array(n - envelope.length));
    expect(
      (await verifyProducerEnvelope(id, pad(8192), [s.key])).findings.map(
        (f) => f.code,
      ),
    ).toEqual(["envelope_malformed"]);
    expect(
      (await verifyProducerEnvelope(id, pad(8193), [s.key])).findings.map(
        (f) => f.code,
      ),
    ).toEqual(["envelope_too_large"]);
  });
  mldsa(
    "a nested container over sixteen elements is envelope_malformed",
    async () => {
      const s = signer(-49);
      const ints = Uint8Array.from({ length: 17 }, () => 0);
      const extra = concat(Uint8Array.of(0x09), head(4, 17), ints);
      const { envelope } = await envelopeFor(s, id, { extra });
      expect(
        (await verifyProducerEnvelope(id, envelope, [s.key])).findings.map(
          (f) => f.code,
        ),
      ).toEqual(["envelope_malformed"]);
      const small = concat(
        Uint8Array.of(0x09),
        head(4, 16),
        ints.subarray(0, 16),
      );
      const ok = await envelopeFor(s, id, { extra: small });
      expect(
        (await verifyProducerEnvelope(id, ok.envelope, [s.key])).findings.map(
          (f) => f.code,
        ),
      ).toEqual(["envelope_protected_headers_invalid"]);
    },
  );
});

describe("ML-DSA verification holds the bytes it checked", () => {
  mldsa(
    "mutating the candidate or the Buffer during verification does not change what is verified",
    async () => {
      const s = signer(-49);
      const { envelope } = await envelopeFor(s, id);
      const candidate: CoseKey = { ...s.key, pub: Uint8Array.from(s.key.pub) };
      const input = Buffer.from(envelope);
      const pending = verifyProducerEnvelope(id, input, [candidate]);
      candidate.pub.fill(0); // after the call started, before it can finish
      input.fill(0);
      const result = await pending;
      expect(result.ok).toBe(true);
      expect(result.publicKey).toEqual(s.key.pub);
    },
  );
  mldsa(
    "a failed verification reports no algorithm and no key, as Go",
    async () => {
      const s = signer(-49);
      const { envelope } = await envelopeFor(s, id);
      const bad = Uint8Array.from(envelope);
      bad[bad.length - 1]! ^= 1;
      const result = await verifyProducerEnvelope(id, bad, [s.key]);
      expect(result.alg).toBeUndefined();
      expect(result.publicKey).toBeUndefined();
    },
  );
});

describe("a runtime with no SubtleCrypto", () => {
  mldsa(
    "an alg -50 record with a SHA-384 kid is unchecked only if an alg -50 AKP candidate exists",
    async () => {
      const s = signer(-50);
      const other = signer(-49);
      const body = {
        canonicalization_id: "jcs",
        capsule_version: 4,
        action: "demo",
      };
      const capsuleId = await sha256Hex(jcs(body));
      const { envelope, kid } = await envelopeFor(s, capsuleId, {
        hash: "SHA-384",
      });
      const rec = {
        ...body,
        signature: Buffer.from(envelope).toString("hex"),
        key_id: Buffer.from(kid).toString("hex"),
      };
      fallback.mode = "unloadable";
      vi.stubGlobal("crypto", { subtle: undefined });
      try {
        const withCandidate = await verifyProducerEnvelope(
          capsuleId,
          envelope,
          [s.key],
        );
        expect(withCandidate.ok).toBe(false);
        expect(withCandidate.findings).toEqual([]);
        expect(withCandidate.signatureNotChecked).toMatch(/no SHA-384 digest/);
        expect((await verifyRecordSignature(rec, [s.key])).verdict).toBe(
          "unchecked",
        );
        // Only a -49 candidate: nothing could match whatever the digest.
        expect(
          (
            await verifyProducerEnvelope(capsuleId, envelope, [other.key])
          ).findings.map((f) => f.code),
        ).toEqual(["envelope_key_unresolved"]);
        // Unresolved: a check that could not run (AAC -07 Key discovery).
        expect((await verifyRecordSignature(rec, [other.key])).verdict).toBe(
          "unchecked",
        );
      } finally {
        vi.unstubAllGlobals();
      }
    },
  );
});

describe("record-level ML-DSA signatures", () => {
  async function record(s: Signer, hash: "SHA-256" | "SHA-384" = "SHA-256") {
    const body = {
      canonicalization_id: "jcs",
      capsule_version: 4,
      action: "demo",
    };
    const capsuleId = await sha256Hex(jcs(body));
    const { envelope, kid } = await envelopeFor(s, capsuleId, { hash });
    return {
      ...body,
      signature: Buffer.from(envelope).toString("hex"),
      key_id: Buffer.from(kid).toString("hex"),
    };
  }
  for (const alg of [-49, -50] as const)
    mldsa(
      `a real alg ${alg} record is authored through candidate keys, key_id bound to the thumbprint`,
      async () => {
        const s = signer(alg);
        const rec = await record(s);
        expect(await verifyRecordSignature(rec, [s.key])).toEqual({
          verdict: "authored",
          messages: [],
        });
        const forged = {
          ...rec,
          key_id: createHash("sha256").update("other").digest("hex"),
        };
        expect((await verifyRecordSignature(forged, [s.key])).verdict).toBe(
          "invalid",
        );
        expect(
          (
            await verifyRecordSignature(
              { ...rec, key_id: Buffer.from(s.key.pub).toString("hex") },
              [s.key],
            )
          ).verdict,
        ).toBe("invalid");
        // No candidate key: unresolved, a check that could not run.
        const unresolved = await verifyRecordSignature(rec);
        expect(unresolved.verdict).toBe("unchecked");
        expect(unresolved.messages[0]).toMatch(
          /producer envelope key not resolved \(envelope_key_unresolved\): no candidate key has the COSE Key Thumbprint in kid$/,
        );
        expect(unresolved.messages[0]).not.toMatch(/Ed25519/);
        const tampered = {
          ...rec,
          signature: `${rec.signature.slice(0, -2)}00`,
        };
        expect(
          (await verifyRecordSignature(tampered, [s.key])).messages[0],
        ).toMatch(/ML-DSA signature does not verify/);
      },
    );
  mldsa(
    "a record on a runtime without ML-DSA is unchecked only while key_id still matches",
    async () => {
      const s = signer(-49);
      const rec = await record(s);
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
              Object.assign(new Error("no"), { name: "NotSupportedError" }),
            )
          : (real as (...a: unknown[]) => Promise<CryptoKey>)(
              format,
              ...rest,
            )) as never);
      const graded = await verifyRecordSignature(rec, [s.key]);
      expect(graded.verdict).toBe("unchecked");
      expect(graded.messages[0]).toMatch(/not checked/);
      const forged = {
        ...rec,
        key_id: createHash("sha256").update("other").digest("hex"),
      };
      expect((await verifyRecordSignature(forged, [s.key])).verdict).toBe(
        "invalid",
      );
    },
  );
});

describe("an ML-DSA record whose key_id and kid use different thumbprint hashes", () => {
  const body = {
    canonicalization_id: "jcs",
    capsule_version: 4,
    action: "demo",
  };
  const hexOf = (b: Uint8Array) => Buffer.from(b).toString("hex");
  type Hash = "SHA-256" | "SHA-384";
  async function mixed(kidHash: Hash, keyIdHash: Hash, alg: -49 | -50 = -50) {
    const s = signer(alg);
    const other = signer(alg);
    const { envelope } = await envelopeFor(s, await sha256Hex(jcs(body)), {
      hash: kidHash,
    });
    const record = {
      ...body,
      signature: hexOf(envelope),
      key_id: hexOf((await coseKeyThumbprint(s.key, keyIdHash))!),
    };
    const forged = {
      ...record,
      key_id: hexOf((await coseKeyThumbprint(other.key, keyIdHash))!),
    };
    return { s, other, record, forged, keys: [other.key, s.key] };
  }
  const grade = async (record: unknown, keys: CoseKey[]) =>
    (await verifyRecordSignature(record, keys)).verdict;
  /** importKey of an ML-DSA key fails as on Node 22, after running `during`. */
  // No WebCrypto ML-DSA and no loadable JavaScript fallback.
  const noMlDsa = (during: () => void = () => {}) =>
    vi.spyOn(globalThis.crypto.subtle, "importKey").mockImplementation(() => {
      fallback.mode = "unloadable";
      during();
      return Promise.reject(
        Object.assign(new Error("Unrecognized algorithm name"), {
          name: "NotSupportedError",
        }),
      );
    });

  for (const [kidHash, keyIdHash] of [
    ["SHA-256", "SHA-384"],
    ["SHA-384", "SHA-256"],
  ] as const) {
    const name = `${kidHash} kid, ${keyIdHash} key_id`;
    mldsa(`${name}: authored, another key's thumbprint invalid`, async () => {
      const { record, forged, keys } = await mixed(kidHash, keyIdHash);
      expect(await grade(record, keys)).toBe("authored");
      expect(await grade(forged, keys)).toBe("invalid");
    });
    mldsa(`${name}: unchecked without WebCrypto ML-DSA`, async () => {
      const { record, forged, keys } = await mixed(kidHash, keyIdHash);
      noMlDsa();
      expect(await grade(record, keys)).toBe("unchecked");
      expect(await grade(forged, keys)).toBe("invalid");
    });
    mldsa(`${name}: unchecked with no SubtleCrypto`, async () => {
      const { s, record, keys } = await mixed(kidHash, keyIdHash);
      fallback.mode = "unloadable";
      vi.stubGlobal("crypto", { subtle: undefined });
      try {
        expect(await grade(record, keys)).toBe("unchecked");
        // A candidate that cannot be the signing key matches no kid: the key
        // is unresolved, so the signature could not be checked.
        const empty: CoseKey = { ...s.key, pub: new Uint8Array() };
        expect(await grade(record, [empty])).toBe("unchecked");
        const sameHash = {
          ...record,
          key_id: hexOf(
            (await verifyProducerEnvelope(
              await sha256Hex(jcs(body)),
              hexToBytes(record.signature),
              keys,
            ))!.kid!,
          ),
        };
        expect(await grade(sameHash, [empty])).toBe("unchecked");
      } finally {
        vi.unstubAllGlobals();
      }
    });
  }
  mldsa(
    "with no SubtleCrypto a SHA-256 key_id naming no eligible candidate is invalid",
    async () => {
      const { s, forged } = await mixed("SHA-384", "SHA-256");
      const empty: CoseKey = { ...s.key, pub: new Uint8Array() };
      const namesEmpty = {
        ...forged,
        key_id: hexOf((await coseKeyThumbprint(empty, "SHA-256"))!),
      };
      fallback.mode = "unloadable";
      vi.stubGlobal("crypto", { subtle: undefined });
      try {
        expect(await grade(forged, [s.key])).toBe("invalid");
        expect(await grade(namesEmpty, [empty, s.key])).toBe("invalid");
      } finally {
        vi.unstubAllGlobals();
      }
    },
  );
  mldsa(
    "emptying the candidate list during verification keeps the selected key",
    async () => {
      const { record, keys } = await mixed("SHA-256", "SHA-384");
      noMlDsa(() => keys.splice(0));
      expect(await grade(record, keys)).toBe("unchecked");
    },
  );
  mldsa("a -49 record refuses a SHA-384 key_id", async () => {
    const { record, keys } = await mixed("SHA-256", "SHA-384", -49);
    expect(await grade(record, keys)).toBe("invalid");
  });
});

// #322: a small-order key verifies a forged signature over any message, and
// whether WebCrypto refuses it depends on the runtime, so the refusal is
// local: a WebCrypto that accepts everything must not change the verdict.
describe("small-order Ed25519 producer keys", () => {
  const p1 = Uint8Array.of(0xee, ...new Array(30).fill(0xff), 0x7f);
  const keys: Record<string, Uint8Array> = {
    identity: Uint8Array.of(1, ...new Array(31).fill(0)),
    "identity y = p + 1": p1,
    "order 2": Uint8Array.of(0xec, ...new Array(30).fill(0xff), 0x7f),
    "order 4": new Uint8Array(32),
  };
  for (const [name, key] of Object.entries(keys))
    it(`refuses ${name} before WebCrypto`, async () => {
      const capsuleId = "20".repeat(32);
      const entries = [
        concat(Uint8Array.of(0x01), cint(-8)),
        concat(Uint8Array.of(0x03), ctext(CT)),
        concat(Uint8Array.of(0x04), cbytes(key)),
      ];
      const protectedBytes = concat(head(5, entries.length), ...entries);
      const forged = new Uint8Array(64);
      forged[0] = 1;
      const envelope = encodeProducerEnvelope(
        protectedBytes,
        hexToBytes(capsuleId),
        forged,
      );
      const verify = vi
        .spyOn(globalThis.crypto.subtle, "verify")
        .mockResolvedValue(true);
      const result = await verifyProducerEnvelope(capsuleId, envelope);
      expect(result.ok).toBe(false);
      expect(result.findings.map((f) => f.code)).toEqual([
        "envelope_signature_invalid",
      ]);
      expect(verify).not.toHaveBeenCalled();
    });

  it("verifyWithKey refuses a small-order Ed25519 key", async () => {
    const forged = new Uint8Array(64);
    forged[0] = 1;
    expect(
      await verifyWithKey(
        { kty: 1, alg: -8, crv: 6, pub: keys.identity! },
        -8,
        new TextEncoder().encode("any message"),
        forged,
      ),
    ).toBe(false);
  });
});

describe("alg -19 (Ed25519, RFC 9864) is a receipt alg, not an envelope alg", () => {
  const pair = generateKeyPairSync("ed25519");
  const pub = new Uint8Array(
    pair.publicKey.export({ format: "der", type: "spki" }),
  ).slice(-32);

  it("refuses a Producer Envelope carrying -19 though its signature is valid", async () => {
    const capsuleId = "00".repeat(32);
    const protectedBytes = concat(
      head(5, 3),
      cint(1),
      cint(-19),
      cint(3),
      ctext(CT),
      cint(4),
      cbytes(pub),
    );
    const payload = new Uint8Array(32);
    const signature = new Uint8Array(
      nodeSign(
        null,
        producerEnvelopeSigningBytes(protectedBytes, payload),
        pair.privateKey,
      ),
    );
    const result = await verifyProducerEnvelope(
      capsuleId,
      encodeProducerEnvelope(protectedBytes, payload, signature),
    );
    expect(result.ok).toBe(false);
    expect(result.findings[0]?.code).toBe("envelope_algorithm_mismatch");
  });

  it("verifyWithKey checks -19 as it checks -8", async () => {
    const message = new TextEncoder().encode("message");
    const signature = new Uint8Array(nodeSign(null, message, pair.privateKey));
    const key: CoseKey = { kty: 1, alg: 0, crv: 6, pub };
    for (const alg of [-8, -19]) {
      expect(await verifyWithKey(key, alg, message, signature)).toBe(true);
      expect(
        await verifyWithKey(key, alg, new TextEncoder().encode("x"), signature),
      ).toBe(false);
    }
    expect(
      parseCoseKey(
        concat(
          head(5, 4),
          cint(1),
          cint(1),
          cint(3),
          cint(-19),
          cint(-1),
          cint(6),
          cint(-2),
          cbytes(pub),
        ),
      ),
    ).toMatchObject({ kty: 1, alg: -19 });
  });
});
