import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  buildDisclosureEnvelope,
  buildDisclosureEnvelopeFromPolicy,
  decodeStrictJson,
  type ParsedJson,
} from "../src/index.js";
import { jsonDigest } from "../src/json.js";

const vectors = resolve(
  import.meta.dirname,
  "..",
  "..",
  "vectors",
  "disclosure-policy",
);
const policy =
  '{"format_version":"1","recipients":{"a":{"disclose":["agent_input"]}}}';
type Obj = Record<string, ParsedJson>;

const nested = (depth: number): ParsedJson => {
  let value: ParsedJson = null;
  for (let i = 0; i < depth; i += 1) value = [value];
  return value;
};

// The vector Capsule with only the given commitments.
async function capsuleWith(digests: Record<string, ParsedJson>): Promise<Obj> {
  const input = decodeStrictJson(
    readFileSync(resolve(vectors, "pos-two-recipients-auditor", "input.json")),
  ) as unknown as { capsule: Obj };
  const compute = (input.capsule.model_attestation as Obj)
    .compute_attestation as Obj;
  delete compute.agent_input_digest;
  delete compute.agent_output_digest;
  for (const [key, value] of Object.entries(digests))
    compute[key] = await jsonDigest(value);
  return input.capsule;
}

const readsBack = (value: unknown) =>
  decodeStrictJson(Buffer.from(JSON.stringify(value)));

const deeperCapsule = async (depth: number): Promise<Obj> => {
  const capsule = await capsuleWith({ agent_input_digest: null });
  capsule.extra = nested(depth - 1);
  return capsule;
};

describe("disclosure envelope limits", () => {
  it("reads back the accepted boundary envelope with the strict reader", async () => {
    const preimage = nested(126);
    const capsule = await capsuleWith({ agent_input_digest: preimage });
    const envelope = await buildDisclosureEnvelope(capsule, {
      agent_input: preimage,
    });
    expect(readsBack(envelope)).toEqual(envelope);
    const viaPolicy = await buildDisclosureEnvelopeFromPolicy(
      capsule,
      { agent_input: preimage },
      policy,
      "a",
    );
    expect(readsBack(viaPolicy)).toEqual(viaPolicy);
  });

  it("refuses one level deeper, which the strict reader would refuse", async () => {
    const preimage = nested(127);
    const capsule = await capsuleWith({ agent_input_digest: preimage });
    await expect(
      buildDisclosureEnvelope(capsule, { agent_input: preimage }),
    ).rejects.toThrow(/^disclosure_mismatch: agent_input$/);
    await expect(
      buildDisclosureEnvelopeFromPolicy(
        capsule,
        { agent_input: preimage },
        policy,
        "a",
      ),
    ).rejects.toThrow(/^disclosure_mismatch: agent_input$/);
    expect(() =>
      readsBack({ capsule, disclosures: { agent_input: preimage } }),
    ).toThrow();
  });

  it("puts the Capsule boundary at 127", async () => {
    const envelope = await buildDisclosureEnvelope(
      await deeperCapsule(127),
      {},
    );
    expect(readsBack(envelope)).toEqual(envelope);
    for (const disclosures of [{}, { agent_input: null }])
      await expect(
        buildDisclosureEnvelope(await deeperCapsule(128), disclosures),
      ).rejects.toThrow(/^disclosure_mismatch: capsule$/);
  });

  it("reports the first refusal in sorted order and the Capsule last", async () => {
    const deep = nested(127);
    const capsule = await capsuleWith({ agent_input_digest: deep });
    await expect(
      buildDisclosureEnvelope(capsule, {
        agent_output: null,
        agent_input: deep,
      }),
    ).rejects.toThrow(/^disclosure_mismatch: agent_input$/);
    await expect(
      buildDisclosureEnvelope(
        await capsuleWith({ agent_output_digest: null }),
        { agent_output: null, agent_input: null },
      ),
    ).rejects.toThrow(/^disclosure_no_committed_digest: agent_input$/);
    const both =
      '{"format_version":"1","recipients":{"a":{"disclose":["agent_input","agent_output"]}}}';
    await expect(
      buildDisclosureEnvelopeFromPolicy(
        await deeperCapsule(128),
        { agent_input: null, agent_output: null },
        both,
        "a",
      ),
    ).rejects.toThrow(/^disclosure_no_committed_digest: agent_output$/);
  });

  it("returns the members it checked, not later additions", async () => {
    const preimage = nested(126);
    const capsule = await capsuleWith({ agent_input_digest: preimage });
    const disclosures: Obj = { agent_input: preimage };
    const pending = buildDisclosureEnvelope(capsule, disclosures);
    disclosures.agent_output = nested(127);
    const envelope = await pending;
    expect(Object.keys(envelope.disclosures)).toEqual(["agent_input"]);
  });

  it("keeps a long integer in a policy from reordering the refusals", async () => {
    const digits = "9".repeat(4301);
    const first = `{"format_version":"1","recipients":{"a":{"disclose":["secret"]},"b":{"disclose":[${digits}]}}}`;
    const capsule = await capsuleWith({});
    await expect(
      buildDisclosureEnvelopeFromPolicy(capsule, {}, first, "a"),
    ).rejects.toThrow(/^disclosure_ineligible_field: secret$/);
    const alone = `{"format_version":"1","recipients":{"a":{"disclose":[${digits}]}}}`;
    await expect(
      buildDisclosureEnvelopeFromPolicy(capsule, {}, alone, "a"),
    ).rejects.toThrow(/^policy_malformed/);
  });

  it("orders refused members by code point, as the other languages do", async () => {
    const capsule = await capsuleWith({});
    await expect(
      buildDisclosureEnvelope(capsule, { "\u{10000}": null, "\ue000": null }),
    ).rejects.toThrow(/^disclosure_ineligible_field: \ue000$/);
  });

  it("refuses anything but plain JSON data before it can run or expand", async () => {
    const base = await capsuleWith({ agent_input_digest: null });
    let called = 0;
    class Boxed {
      toJSON(): string {
        called += 1;
        return "x";
      }
    }
    const getter = Object.defineProperty({}, "a", {
      enumerable: true,
      get: () => {
        called += 1;
        return 1;
      },
    });
    const withToJson = { toJSON: () => "x" };
    // eslint-disable-next-line no-sparse-arrays
    const sparse = [1, , 3];
    let shared: unknown = [];
    for (let i = 0; i < 127; i += 1) shared = [shared, shared];
    const cyclic: unknown[] = [];
    cyclic.push(cyclic);
    for (const extra of [
      new Boxed(),
      getter,
      withToJson,
      sparse,
      shared,
      cyclic,
      new Date(0),
      undefined,
      () => 1,
      Object.create({ inherited: 1 }),
    ]) {
      const capsule = { ...base, extra } as unknown as Obj;
      await expect(buildDisclosureEnvelope(capsule, {})).rejects.toThrow(
        /^disclosure_mismatch: capsule$/,
      );
    }
    expect(called).toBe(0);
  });
});
