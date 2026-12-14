// A digest has no answer to give about its input: a runtime that rejects one as
// NotSupportedError (no such hash) or DataError has checked nothing. The record
// must read "not checked" (ComputationFailedError), never invalid or mismatch,
// also where SubtleCrypto is frozen and a page cannot wrap its digest.

import { afterEach, describe, expect, it, vi } from "vitest";
import { coseKeyThumbprint } from "../src/cosekey.js";
import { verifyDisclosureEnvelope } from "../src/disclosure-envelope.js";
import { verifyEd25519Cofactored } from "../src/ed25519-cofactored.js";
import {
  ComputationFailedError,
  jsonDigest,
  type ParsedJson,
} from "../src/json.js";
import { computeCapsuleId, verifyClass1 } from "../src/verify.js";
import { sealEvidenceBundle, TEST_KEYS } from "./helpers/sealed-bundle.js";

type Obj = Record<string, unknown>;

const realSubtle = globalThis.crypto.subtle;

afterEach(() => vi.unstubAllGlobals());

const value = { marker: "disclosed" };

/** A record that is valid, committing to `value` as its agent_input. */
async function record(extra: Obj = {}): Promise<Obj> {
  const { bundle } = await sealEvidenceBundle(
    {
      root: "only",
      records: [{ capsule_id: "only", key_id: TEST_KEYS.a }],
      disclosures: {},
    },
    { signCheckpoint: true },
  );
  const body: Obj = {
    ...(bundle.records as Obj[])[0]!,
    model_attestation: {
      compute_attestation: { agent_input_digest: await jsonDigest(value) },
    },
    ...extra,
  };
  delete body.capsule_id;
  delete body.signature;
  delete body.key_id;
  body.capsule_id = await computeCapsuleId(body as never);
  return body;
}

/** Freezes a SubtleCrypto whose digest rejects with `name`; the rest is real. */
function freezeWithoutDigest(name: string): void {
  const subtle = Object.freeze({
    digest: () => Promise.reject(new DOMException("unsupported", name)),
    importKey: realSubtle.importKey.bind(realSubtle),
    verify: realSubtle.verify.bind(realSubtle),
  });
  vi.stubGlobal("crypto", Object.freeze({ subtle }));
}

describe.each(["NotSupportedError", "DataError"])(
  "a digest rejected with %s",
  (name) => {
    const failed = async (run: () => Promise<unknown>): Promise<void> => {
      freezeWithoutDigest(name);
      const error = await run().then(
        (result) => ({ returned: result }),
        (rejection: unknown) => rejection,
      );
      expect(error).toBeInstanceOf(ComputationFailedError);
      expect((error as ComputationFailedError).cause).toMatchObject({ name });
    };

    it("leaves a valid record not checked, not invalid", async () => {
      const valid = await record();
      expect((await verifyClass1(valid as never)).ok).toBe(true);
      await failed(() => verifyClass1(valid as never));
    });

    it("leaves a matching disclosure not checked, not a mismatch", async () => {
      const input = {
        capsule: await record(),
        disclosures: { agent_input: value },
      } as ParsedJson;
      expect((await verifyDisclosureEnvelope(input)).ok).toBe(true);
      await failed(() => verifyDisclosureEnvelope(input));
    });

    it("still reports a record wrong without any digest", async () => {
      const wrong = await record({ action_type: "nonsense" });
      freezeWithoutDigest(name);
      expect((await verifyClass1(wrong as never)).ok).toBe(false);
    });

    it.each(["SHA-256", "SHA-384"] as const)(
      "is a failed computation for a %s key thumbprint",
      async (hash) => {
        const key = {
          kty: 7,
          alg: -50,
          crv: 0,
          pub: new Uint8Array(32),
        };
        await failed(() => coseKeyThumbprint(key as never, hash));
      },
    );

    it("is a failed computation for the cofactored SHA-512", async () => {
      const pair = (await realSubtle.generateKey("Ed25519", true, [
        "sign",
        "verify",
      ])) as CryptoKeyPair;
      const message = new TextEncoder().encode("message");
      const signature = new Uint8Array(
        await realSubtle.sign("Ed25519", pair.privateKey, message),
      );
      const publicKey = new Uint8Array(
        await realSubtle.exportKey("raw", pair.publicKey),
      );
      await expect(
        verifyEd25519Cofactored(publicKey, signature, message),
      ).resolves.toBe(true);
      await failed(() =>
        verifyEd25519Cofactored(publicKey, signature, message),
      );
    });
  },
);
