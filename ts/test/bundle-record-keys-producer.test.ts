/**
 * The producers write record-keys/v1: only the keys the records name, once
 * each, in record order, at most 16.
 */
import { generateKeyPairSync, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { describe, expect, it, vi } from "vitest";

import {
  buildEvidenceBundle,
  buildUnprovenBundle,
  verifyBundle,
} from "../src/bundle.js";
import { coseKeyThumbprint } from "../src/cosekey.js";
import { probeMlDsaNative } from "../src/json.js";
import { addRecordKeys } from "../src/record-keys.js";
import type { CoseKey } from "../src/producer-envelope-verification.js";
import {
  CONTENT_TYPE,
  encodeProducerEnvelope,
  producerEnvelopeSigningBytes,
} from "../src/producer-envelope-wire.js";
import { capsule, makeLog, Records } from "./producer-log.js";

const capable = await probeMlDsaNative();
const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex");

const sample = (): Record<string, unknown> =>
  (
    JSON.parse(
      readFileSync(
        resolve(process.cwd(), "../vectors/bundle/record-keys/vectors.json"),
        "utf8",
      ),
    ) as {
      cases: { id: string; bundle: { records: Record<string, unknown>[] } }[];
    }
  ).cases.find((c) => c.id === "seventeen-named-keys")!.bundle.records as never;

function signer() {
  const { publicKey, privateKey } = generateKeyPairSync("ml-dsa-65" as never);
  const jwk = publicKey.export({ format: "jwk" }) as { pub: string };
  const key: CoseKey = {
    kty: 7,
    alg: -49,
    crv: 0,
    pub: Uint8Array.from(Buffer.from(jwk.pub, "base64url")),
  };
  return async (record: Record<string, unknown>) => {
    const kid = (await coseKeyThumbprint(key, "SHA-256"))!;
    // {1: -49, 3: content type, 4: kid}
    const protectedBytes = Uint8Array.from([
      ...[0xa3, 0x01, 0x38, 48, 0x03, 0x78, CONTENT_TYPE.length],
      ...Buffer.from(CONTENT_TYPE),
      ...[0x04, 0x58, kid.length],
      ...kid,
    ]);
    const payload = Uint8Array.from(
      Buffer.from(record.capsule_id as string, "hex"),
    );
    const signature = sign(
      null,
      producerEnvelopeSigningBytes(protectedBytes, payload),
      privateKey,
    );
    return {
      key,
      record: <Record<string, unknown>>{
        ...record,
        signature: hex(
          encodeProducerEnvelope(protectedBytes, payload, signature),
        ),
        key_id: hex(kid),
      },
    };
  };
}

/** The vector's 17 records, each signed by a fresh key of its own. */
const seventeen = async () =>
  Promise.all(
    (sample() as unknown as Record<string, unknown>[]).map((r) => signer()(r)),
  );

const entries = (bundle: Record<string, unknown>): string[] =>
  (bundle.extensions as { "record-keys/v1": { cose_keys: string[] } })[
    "record-keys/v1"
  ].cose_keys;

// The COSE_Key {1: 7, 3: -49, -1: pub} of an ML-DSA-65 public key.
const cose = (key: CoseKey): string =>
  "a301070338302059" + "07a0" + hex(key.pub);

describe.runIf(capable)("record-keys/v1 from the Bundle producers", () => {
  it("carries only named keys, once each, in record order", async () => {
    const sign1 = signer();
    const all = sample() as unknown as Record<string, unknown>[];
    const a = await sign1(all[0]!);
    const b = await signer()(all[1]!);
    const c = await sign1(all[2]!);
    const unnamed = await signer()(all[3]!);
    const built = await buildUnprovenBundle([a.record, b.record, c.record], {
      root: a.record.capsule_id as string,
      candidateKeys: [unnamed.key, b.key, a.key],
    });
    expect(entries(built)).toEqual([cose(a.key), cose(b.key)]);
    const read = await verifyBundle(built, { strict: true });
    expect(read.strict.records.map((r) => r.keySource)).toEqual([
      "bundle",
      "bundle",
      "bundle",
    ]);
  });

  it("carries the first 16 and reports the rest", async () => {
    const signed = await seventeen();
    const left: string[][] = [];
    const built = await buildUnprovenBundle(
      signed.map((s) => s.record),
      {
        root: signed[0]!.record.capsule_id as string,
        candidateKeys: signed.map((s) => s.key).reverse(),
        leftOutRecordKeys: (kids) => left.push([...kids]),
      },
    );
    expect(entries(built)).toEqual(signed.slice(0, 16).map((s) => cose(s.key)));
    expect(left).toEqual([[signed[16]!.record.key_id]]);
    const read = await verifyBundle(built, { strict: true });
    expect(read.strict.records[16]!.signature).toBe("unchecked");
  });

  it("warns of the keys left out when given no callback", async () => {
    const signed = await seventeen();
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    await buildUnprovenBundle(
      signed.map((s) => s.record),
      {
        root: signed[0]!.record.capsule_id as string,
        candidateKeys: signed.map((s) => s.key),
      },
    );
    expect(warn.mock.calls.join()).toContain(signed[16]!.record.key_id);
    warn.mockRestore();
  });

  it("reports nothing when it refuses the Bundle", async () => {
    const signed = await seventeen();
    const records = signed.map((s) => s.record);
    const bad = records[16]!.signature as string;
    records[16]!.signature =
      bad.slice(0, -2) + (bad.endsWith("00") ? "01" : "00");
    const left: unknown[] = [];
    await expect(
      buildUnprovenBundle(records, {
        root: records[0]!.capsule_id as string,
        candidateKeys: signed.map((s) => s.key),
        leftOutRecordKeys: (kids) => left.push(kids),
      }),
    ).rejects.toThrow(/does not verify/);
    expect(left).toEqual([]);
  });

  it("writes no block without a key", async () => {
    const one = await signer()(
      (sample() as unknown as Record<string, unknown>[])[0]!,
    );
    const root = one.record.capsule_id as string;
    const built = await buildUnprovenBundle([one.record], { root });
    expect(built.extensions).toBeUndefined();
  });

  it("drops a block it did not build", async () => {
    const added = await addRecordKeys(
      { records: [], extensions: { "record-keys/v1": {} } },
      [],
    );
    expect(Object.hasOwn(added.bundle, "extensions")).toBe(false);
  });

  it("refuses a caller's block", async () => {
    const record = await capsule("pq");
    const id = record.capsule_id as string;
    const records = new Records();
    records.held.set(id, {
      capsule: new TextEncoder().encode(JSON.stringify(record)),
      producerEnvelope: new Uint8Array(),
    });
    await expect(
      buildEvidenceBundle(await makeLog([id], records), {
        root: id,
        intervalFrom: 1,
        extensions: { "record-keys/v1": { cose_keys: [] } },
      }),
    ).rejects.toThrow(/kinds this producer owns/);
  });
});
