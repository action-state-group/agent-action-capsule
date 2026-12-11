import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  buildDisclosureEnvelopeFromPolicy,
  decodeStrictJson,
  parseDisclosurePolicy,
  verifyDisclosureEnvelope,
  type ParsedJson,
} from "../src/index.js";
import { jsonDigest, type JsonNumber } from "../src/json.js";

const root = resolve(
  import.meta.dirname,
  "..",
  "..",
  "vectors",
  "disclosure-policy",
);
const manifest = JSON.parse(
  readFileSync(resolve(root, "vectors.json"), "utf8"),
) as { count: number; cases: Array<{ name: string }> };

interface PolicyInput {
  capsule: Record<string, ParsedJson>;
  record: Record<string, ParsedJson>;
  policy: string;
  recipient: string;
  synthetic_nesting?: Record<string, number>;
}

const nestedArrays = (depth: number): ParsedJson => {
  let value: ParsedJson = null;
  for (let i = 0; i < depth; i += 1) value = [value];
  return value;
};

const readInput = (name: string): PolicyInput => {
  const input = decodeStrictJson(
    readFileSync(resolve(root, name, "input.json")),
  ) as unknown as PolicyInput;
  // A synthetic case's text would itself nest past the limit, so the member's
  // preimage is built here.
  for (const [member, depth] of Object.entries(input.synthetic_nesting ?? {}))
    input.record[member] = nestedArrays(
      Number((depth as unknown as JsonNumber).raw),
    );
  return input;
};

describe("disclosure policy corpus", () => {
  it("counts every case", () => {
    expect(manifest.count).toBe(manifest.cases.length);
  });
  for (const item of manifest.cases) {
    it(item.name, async () => {
      const input = readInput(item.name);
      const expected = JSON.parse(
        readFileSync(resolve(root, item.name, "expected.json"), "utf8"),
      ) as { ok: boolean; error_code: string | null; members: string[] | null };
      // A synthetic preimage must match its committed digest, or the build would
      // be refused for the digest and the depth check would go unproven.
      for (const member of Object.keys(input.synthetic_nesting ?? {})) {
        const compute = (
          input.capsule.model_attestation as Record<string, ParsedJson>
        ).compute_attestation as Record<string, ParsedJson>;
        expect(await jsonDigest(input.record[member] as ParsedJson)).toBe(
          compute[`${member}_digest`],
        );
      }
      const run = () =>
        buildDisclosureEnvelopeFromPolicy(
          input.capsule,
          input.record,
          input.policy,
          input.recipient,
        );
      if (!expected.ok) {
        const error = await run().then(
          () => undefined,
          (e: Error) => e,
        );
        expect(error).toBeInstanceOf(Error);
        expect((error as Error).message.split(":")[0]).toBe(
          expected.error_code,
        );
        return;
      }
      const envelope = await run();
      expect(Object.keys(envelope.disclosures).sort()).toEqual(
        expected.members,
      );
      for (const [member, value] of Object.entries(envelope.disclosures))
        expect(value).toEqual(input.record[member]);
      expect((await verifyDisclosureEnvelope(envelope)).ok).toBe(true);
    });
  }
});

describe("disclosure policy parsing", () => {
  it("holds back unlisted members", async () => {
    const input = readInput("pos-two-recipients-customer");
    const envelope = await buildDisclosureEnvelopeFromPolicy(
      input.capsule,
      input.record,
      input.policy,
      "customer",
    );
    expect(Object.keys(envelope.disclosures)).toEqual(["agent_output"]);
  });
  it("matches recipient ids as own properties only", async () => {
    const input = readInput("pos-two-recipients-customer");
    for (const name of ["constructor", "__proto__", "toString"]) {
      await expect(
        buildDisclosureEnvelopeFromPolicy(
          input.capsule,
          input.record,
          input.policy,
          name,
        ),
      ).rejects.toThrow(/^policy_unknown_recipient/);
    }
  });
  it("rejects ineligible names that exist on Object.prototype", () => {
    expect(() =>
      parseDisclosurePolicy(
        '{"format_version":"1","recipients":{"a":{"disclose":["constructor"]}}}',
      ),
    ).toThrow(/^disclosure_ineligible_field/);
  });
  it("accepts a recipient named __proto__ as an ordinary label", () => {
    const policy = parseDisclosurePolicy(
      '{"format_version":"1","recipients":{"__proto__":{"disclose":["agent_output"]}}}',
    );
    expect(policy.get("__proto__")).toEqual(["agent_output"]);
  });
  it("refuses deep nesting and a byte order mark", () => {
    expect(() =>
      parseDisclosurePolicy(
        `{"format_version":"1","recipients":${"[".repeat(200)}${"]".repeat(200)}}`,
      ),
    ).toThrow(/^policy_malformed/);
    expect(() =>
      parseDisclosurePolicy(
        '﻿{"format_version":"1","recipients":{"a":{"disclose":[]}}}',
      ),
    ).toThrow(/^policy_malformed/);
  });
});

it("never runs a getter of the record it selects from (#795)", async () => {
  const input = readInput("pos-two-recipients-customer");
  let ran = 0;
  const record = Object.defineProperty({ ...input.record }, "agent_output", {
    enumerable: true,
    get: () => {
      ran += 1;
      return input.record.agent_output;
    },
  });
  await expect(
    buildDisclosureEnvelopeFromPolicy(
      input.capsule,
      record,
      input.policy,
      "customer",
    ),
  ).rejects.toThrow("disclosure_mismatch: agent_output");
  expect(ran).toBe(0);
});
