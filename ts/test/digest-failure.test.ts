// A platform computation that fails is not a verdict. The WebCrypto calls are
// made to reject here; a record must then read as "could not be computed"
// (ComputationFailedError), and a record that is wrong without that call must
// still read as wrong.

import { afterEach, describe, expect, it, vi } from "vitest";
import { verifyBundle } from "../src/bundle.js";
import { peerCall } from "../src/cll-checkpoint.js";
import { verifyDisclosureEnvelope } from "../src/disclosure-envelope.js";
import {
  ComputationFailedError,
  jsonDigest,
  probeEd25519,
  probeMlDsa,
  type ParsedJson,
} from "../src/json.js";
import {
  verifyProducerEnvelope,
  verifyRecordSignature,
} from "../src/producer-envelope-verification.js";
import { computeCapsuleId, verifyClass1, verifyStore } from "../src/verify.js";
import { sealEvidenceBundle, TEST_KEYS } from "./helpers/sealed-bundle.js";

type Obj = Record<string, unknown>;
type Method = "digest" | "importKey" | "verify";

const realSubtle = globalThis.crypto.subtle;

const operationError = (): DOMException =>
  new DOMException("injected", "OperationError");

/**
 * Runs `run` over a fresh SubtleCrypto (so nothing cached from an earlier run
 * answers for it) whose calls reject where `fails` says.
 */
async function failing<T>(
  fails: (method: Method, call: number, args: unknown[]) => unknown,
  run: () => Promise<T>,
): Promise<T> {
  let call = 0;
  const wrap =
    (method: Method) =>
    (...args: unknown[]) => {
      const error = fails(method, call++, args);
      if (error !== undefined) return Promise.reject(error);
      return (
        realSubtle[method] as (...a: unknown[]) => Promise<unknown>
      ).apply(realSubtle, args);
    };
  vi.stubGlobal("crypto", {
    subtle: {
      digest: wrap("digest"),
      importKey: wrap("importKey"),
      verify: wrap("verify"),
    },
  });
  try {
    return await run();
  } finally {
    vi.unstubAllGlobals();
  }
}

const every =
  (method: Method) =>
  (called: Method): unknown =>
    called === method ? operationError() : undefined;

/** Fails the digest of exactly the bytes that contain `text`. */
const digestOf =
  (text: string) =>
  (method: Method, _call: number, args: unknown[]): unknown =>
    method === "digest" &&
    new TextDecoder().decode(args[1] as Uint8Array).includes(text)
      ? operationError()
      : undefined;

afterEach(() => vi.unstubAllGlobals());

const source = (): Obj => ({
  root: "second",
  records: [
    { capsule_id: "first", key_id: TEST_KEYS.a },
    {
      capsule_id: "second",
      key_id: TEST_KEYS.a,
      chain: { parent_capsule_id: "first", relation: "follows" },
    },
  ],
  disclosures: {
    first: { agent_input: { marker: "first-input" } },
    second: { agent_output: { marker: "second-output" } },
  },
});

async function sealed(): Promise<{ bundle: Obj; ids: Record<string, string> }> {
  const { bundle, ids } = await sealEvidenceBundle(source(), {
    signCheckpoint: true,
  });
  return { bundle, ids: { ...ids } };
}

const records = (bundle: Obj): Obj[] => bundle.records as Obj[];

/** A record altered after its capsule_id was computed. */
async function alteredRecord(): Promise<Obj> {
  const { bundle } = await sealed();
  return { ...records(bundle)[0]!, operator: "someone-else" };
}

describe("verifyClass1", () => {
  it("rejects when the digest is the only way to the verdict", async () => {
    const { bundle } = await sealed();
    for (const record of [records(bundle)[0]!, await alteredRecord()])
      await expect(
        failing(every("digest"), () => verifyClass1(record as ParsedJson)),
      ).rejects.toBeInstanceOf(ComputationFailedError);
  });

  it("still reads a record invalid that is wrong without the digest", async () => {
    const record = { ...(await alteredRecord()), action_type: "nonsense" };
    const result = await failing(every("digest"), () =>
      verifyClass1(record as ParsedJson),
    );
    expect(result.ok).toBe(false);
    const codes = result.findings.map((finding) => finding.code);
    expect(codes).toContain("action_type_invalid");
    expect(codes).not.toContain("capsule_id_uncomputable");
    expect(codes).not.toContain("capsule_id_mismatch");
  });

  it("does not report a parent missing whose digest failed", async () => {
    const { bundle } = await sealed();
    const [parent, child] = records(bundle) as [Obj, Obj];
    await expect(
      failing(digestOf('"action_id":"first"'), () =>
        verifyClass1(child as ParsedJson, [parent as ParsedJson]),
      ),
    ).rejects.toBeInstanceOf(ComputationFailedError);
  });

  it("verifyStore rejects rather than report a result", async () => {
    const { bundle } = await sealed();
    await expect(
      failing(every("digest"), () =>
        verifyStore(records(bundle) as ParsedJson[]),
      ),
    ).rejects.toBeInstanceOf(ComputationFailedError);
  });
});

describe("verifyRecordSignature", () => {
  it("rejects when only the computation fails", async () => {
    const { bundle } = await sealed();
    for (const method of ["digest", "importKey", "verify"] as const)
      await expect(
        failing(every(method), () => verifyRecordSignature(records(bundle)[0])),
        method,
      ).rejects.toBeInstanceOf(ComputationFailedError);
    await expect(
      failing(every("verify"), async () => {
        const record = records(bundle)[0]!;
        const signature = Buffer.from(record.signature as string, "hex");
        return verifyProducerEnvelope(record.capsule_id as string, signature);
      }),
    ).rejects.toBeInstanceOf(ComputationFailedError);
  });

  it("reads a key_id naming another key invalid beside a failed verify", async () => {
    const { bundle } = await sealed();
    const record = { ...records(bundle)[0]!, key_id: TEST_KEYS.b };
    for (const method of ["importKey", "verify"] as const) {
      const graded = await failing(every(method), () =>
        verifyRecordSignature(record),
      );
      expect(graded.verdict, method).toBe("invalid");
    }
  });

  it("keeps a bad signature and an unusable key invalid", async () => {
    const { bundle } = await sealed();
    const [first, second] = records(bundle) as [Obj, Obj];
    const swapped = { ...first, signature: second.signature };
    expect((await verifyRecordSignature(swapped)).verdict).toBe("invalid");
    const refused = await failing(
      (method) =>
        method === "importKey"
          ? new DOMException("bad key", "DataError")
          : undefined,
      () => verifyRecordSignature(first),
    );
    expect(refused.verdict).toBe("invalid");
  });
});

describe("verifyDisclosureEnvelope", () => {
  const value = { marker: "disclosed" };

  async function envelope(
    disclosures: Obj,
    capsule: Obj = {},
  ): Promise<ParsedJson> {
    const { bundle } = await sealed();
    const body: Obj = {
      ...records(bundle)[0]!,
      model_attestation: {
        compute_attestation: { agent_input_digest: await jsonDigest(value) },
      },
      ...capsule,
    };
    delete body.capsule_id;
    delete body.signature;
    delete body.key_id;
    body.capsule_id = await computeCapsuleId(body as never);
    return { capsule: body, disclosures } as ParsedJson;
  }

  it("rejects when the digest is the only way to the verdict", async () => {
    for (const disclosed of [value, { marker: "tampered" }]) {
      const input = await envelope({ agent_input: disclosed });
      await expect(
        failing(digestOf('"marker"'), () => verifyDisclosureEnvelope(input)),
      ).rejects.toBeInstanceOf(ComputationFailedError);
    }
  });

  it("returns what is proven beside a failed digest", async () => {
    const beside: [Obj, Obj, string | undefined][] = [
      [{ not_a_member: 1 }, {}, "disclosure_ineligible_field"],
      [{ agent_output: 1 }, {}, "disclosure_no_committed_digest"],
      [{}, { action_type: "nonsense" }, undefined],
    ];
    for (const [extra, capsule, code] of beside) {
      const input = await envelope({ agent_input: value, ...extra }, capsule);
      // The member's digest and the capsule_id digest both fail.
      const result = await failing(every("digest"), () =>
        verifyDisclosureEnvelope(input),
      ).catch((error: unknown) => error);
      if (code === undefined) {
        expect(result).toMatchObject({ ok: false, disclosureFindings: [] });
        continue;
      }
      expect(result).toMatchObject({
        ok: false,
        disclosureFindings: [{ code }],
      });
    }
  });
});

describe("verifyBundle", () => {
  /** Every platform call one run makes. */
  async function calls(run: () => Promise<unknown>): Promise<number> {
    let count = 0;
    await failing(() => void count++, run);
    return count;
  }

  it("verifies the fixture when nothing fails", async () => {
    const { bundle } = await sealed();
    const result = await verifyBundle(bundle, { strict: true });
    expect(result.strict.verdict).toBe("VALID");
  });

  it("rejects, whichever call fails, for a valid Bundle", async () => {
    const { bundle } = await sealed();
    const run = () => verifyBundle(bundle, { strict: true });
    const total = await calls(run);
    expect(total).toBeGreaterThan(10);
    for (let failed = 0; failed < total; failed++)
      await expect(
        failing(
          (_method, call) => (call === failed ? operationError() : undefined),
          run,
        ),
        `call ${failed} of ${total}`,
      ).rejects.toBeInstanceOf(ComputationFailedError);
  });

  it("rejects for a valid Bundle without strict mode too", async () => {
    const { bundle } = await sealed();
    const total = await calls(() => verifyBundle(bundle));
    for (let failed = 0; failed < total; failed++)
      await expect(
        failing(
          (_method, call) => (call === failed ? operationError() : undefined),
          () => verifyBundle(bundle),
        ),
        `call ${failed} of ${total}`,
      ).rejects.toBeInstanceOf(ComputationFailedError);
  });

  it("never reads an invalid Bundle as anything but invalid", async () => {
    const { bundle, ids } = await sealed();
    const [first, second] = records(bundle) as [Obj, Obj];
    const altered = {
      ...bundle,
      records: [first, { ...second, operator: "someone-else" }],
    };
    const run = () => verifyBundle(altered, { strict: true });
    const total = await calls(run);
    let returned = 0;
    for (let failed = 0; failed < total; failed++) {
      const result = await failing(
        (_method, call) => (call === failed ? operationError() : undefined),
        run,
      ).catch((error: unknown) => {
        expect(error).toBeInstanceOf(ComputationFailedError);
        return undefined;
      });
      if (result === undefined) continue;
      returned++;
      expect(result.strict.verdict, `call ${failed}`).toBe("INVALID");
    }
    expect(returned).toBeGreaterThan(0);

    // The other record's digest fails: the altered one still reads altered,
    // and the one that could not be computed is not called wrong.
    const result = await failing(digestOf('"action_id":"first"'), run);
    expect(result.strict.verdict).toBe("INVALID");
    const findings = result.strict.claims.flatMap((claim) => claim.findings);
    expect(findings).toContain(`record_identity_invalid:${ids.second}`);
    expect(findings).not.toContain(`record_identity_invalid:${ids.first}`);
    expect(findings).not.toContain(`producer_signature_invalid:${ids.first}`);
    expect(result.capsuleResults[ids.first!]).toBeUndefined();
    for (const claim of result.strict.claims)
      expect(claim.status, claim.name).not.toBe("pass");
  });
});

describe("capability probes", () => {
  it("do not remember a failed call", async () => {
    for (const probe of [probeEd25519, probeMlDsa]) {
      let broken = true;
      await failing(
        (method) =>
          broken && method === "importKey" ? operationError() : undefined,
        async () => {
          await expect(probe()).rejects.toBeInstanceOf(ComputationFailedError);
          broken = false;
          await expect(probe()).resolves.toBeTypeOf("boolean");
        },
      );
    }
  });
});

describe("a failed hash inside cll", () => {
  it("is a failed computation, and other errors are not", async () => {
    const named = Object.assign(new Error("x"), { name: "HashFailureError" });
    for (const error of [named, operationError()])
      await expect(
        peerCall("hash", () => Promise.reject(error)),
      ).rejects.toBeInstanceOf(ComputationFailedError);
    const other = new TypeError("not a proof");
    await expect(peerCall("hash", () => Promise.reject(other))).rejects.toBe(
      other,
    );
  });
});
