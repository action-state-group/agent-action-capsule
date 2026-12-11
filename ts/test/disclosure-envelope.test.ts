import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { resolveDisclosurePath } from "../src/disclosure-path.js";
import {
  asJsonObject,
  buildDisclosureEnvelope,
  computeCapsuleId,
  decodeStrictJson,
  disclosureEligibleFields,
  verifyDisclosureEnvelope,
  jsonDigest,
  type ParsedJson,
} from "../src/index.js";

const root = resolve(
  import.meta.dirname,
  "..",
  "..",
  "vectors",
  "disclosure-envelope",
);
const manifest = JSON.parse(
  readFileSync(resolve(root, "vectors.json"), "utf8"),
) as {
  cases: Array<{ name: string }>;
};

describe("authoritative Disclosure Envelope corpus", () => {
  for (const item of manifest.cases) {
    it(item.name, async () => {
      const input = decodeStrictJson(
        readFileSync(resolve(root, item.name, "input.json")),
      );
      const wrapper = (
        input as { envelope: Parameters<typeof verifyDisclosureEnvelope>[0] }
      ).envelope;
      const expected = JSON.parse(
        readFileSync(resolve(root, item.name, "expected.json"), "utf8"),
      ) as {
        ok: boolean;
        capsule: {
          ok: boolean;
          derived: Record<string, string>;
          capsule_id_recomputed: string | null;
          findings: Array<{ code: string }>;
        };
        disclosures_checked: number;
        disclosures_matched: number;
        disclosure_findings: Array<{ member: string; code: string }>;
      };
      const actual = await verifyDisclosureEnvelope(wrapper);
      expect(actual.ok).toBe(expected.ok);
      expect(actual.capsuleResult.ok).toBe(expected.capsule.ok);
      expect(actual.capsuleResult.assurance).toEqual(expected.capsule.derived);
      // A missing capsule has no recomputed identity (null in the vector).
      expect(actual.capsuleResult.capsuleId ?? null).toBe(
        expected.capsule.capsule_id_recomputed,
      );
      expect(
        actual.capsuleResult.findings.map((finding) => finding.code),
      ).toEqual(expected.capsule.findings.map((finding) => finding.code));
      expect(actual.disclosuresChecked).toBe(expected.disclosures_checked);
      expect(actual.disclosuresMatched).toBe(expected.disclosures_matched);
      expect(actual.disclosureFindings).toEqual(expected.disclosure_findings);
    });
  }
});

it("follows the complete registered path instead of matching its final name", async () => {
  const input = decodeStrictJson(
    readFileSync(
      resolve(root, "pos-disclosure-envelope-nested-input", "input.json"),
    ),
  );
  const wrapper = asJsonObject(asJsonObject(input)?.envelope)!;
  const capsule = asJsonObject(wrapper.capsule)!;
  const committed = resolveDisclosurePath(
    capsule,
    disclosureEligibleFields.agent_input,
  );
  capsule.agent_input_digest = "0".repeat(64);

  expect(
    resolveDisclosurePath(capsule, disclosureEligibleFields.agent_input),
  ).toBe(committed);
  expect((await verifyDisclosureEnvelope(wrapper)).disclosureFindings).toEqual([
    { member: "agent_input", code: "disclosure_match" },
  ]);
});

it("verifies a vector-based commitment for a deeply nested disclosure", async () => {
  const input = decodeStrictJson(
    readFileSync(
      resolve(root, "pos-disclosure-envelope-nested-input", "input.json"),
    ),
  );
  const wrapper = asJsonObject(asJsonObject(input)?.envelope)!;
  const capsule = asJsonObject(wrapper.capsule)!;
  const disclosures = asJsonObject(wrapper.disclosures)!;
  const nested = decodeStrictJson(
    '{"request":{"items":[{"attributes":{"fragile":true},"sku":"A"},{"attributes":{"fragile":false},"sku":"B"}]}}',
  );
  const committedDigest =
    "8842ab7f1b59276804c967ba4a0a3286d359ff624ca2a913e9f0b29b7d4c0f9a";
  disclosures.agent_input = nested;
  const compute = asJsonObject(
    asJsonObject(capsule.model_attestation)?.compute_attestation,
  )!;
  expect(await jsonDigest(nested)).toBe(committedDigest);
  compute.agent_input_digest = committedDigest;
  capsule.capsule_id = await computeCapsuleId(
    capsule as Record<string, ParsedJson>,
  );

  const actual = await verifyDisclosureEnvelope(wrapper);
  expect(actual.ok).toBe(true);
  expect(actual.capsuleResult.ok).toBe(true);
  expect(actual.disclosureFindings).toEqual([
    { member: "agent_input", code: "disclosure_match" },
  ]);
});

it("builds and verifies a deeply nested disclosure", async () => {
  const input = decodeStrictJson(
    readFileSync(
      resolve(root, "pos-disclosure-envelope-nested-input", "input.json"),
    ),
  );
  const wrapper = asJsonObject(asJsonObject(input)?.envelope)!;
  const capsule = asJsonObject(wrapper.capsule)!;
  const value = decodeStrictJson(
    '{"outer":{"items":[{"nested":{"value":"one"}},{"nested":{"value":"two"}}]}}',
  );
  const compute = asJsonObject(
    asJsonObject(capsule.model_attestation)?.compute_attestation,
  )!;
  compute.agent_input_digest = await jsonDigest(value);
  capsule.capsule_id = await computeCapsuleId(capsule);

  const envelope = await buildDisclosureEnvelope(capsule, {
    agent_input: value,
  });

  expect(await verifyDisclosureEnvelope(envelope)).toMatchObject({
    ok: true,
    disclosureFindings: [{ member: "agent_input", code: "disclosure_match" }],
  });
});

it("rejects ineligible, uncommitted, malformed, and mismatched disclosures", async () => {
  const input = decodeStrictJson(
    readFileSync(
      resolve(root, "pos-disclosure-envelope-nested-input", "input.json"),
    ),
  );
  const wrapper = asJsonObject(asJsonObject(input)?.envelope)!;
  const capsule = asJsonObject(wrapper.capsule)!;

  await expect(
    buildDisclosureEnvelope(capsule, { not_eligible: "value" }),
  ).rejects.toThrow("disclosure_ineligible_field: not_eligible");
  await expect(
    buildDisclosureEnvelope(capsule, { agent_output: "value" }),
  ).rejects.toThrow("disclosure_no_committed_digest: agent_output");
  await expect(
    buildDisclosureEnvelope(capsule, { agent_input: "different" }),
  ).rejects.toThrow("disclosure_mismatch: agent_input");

  const compute = asJsonObject(
    asJsonObject(capsule.model_attestation)?.compute_attestation,
  )!;
  compute.agent_input_digest = "malformed";
  await expect(
    buildDisclosureEnvelope(capsule, { agent_input: "value" }),
  ).rejects.toThrow("disclosure_no_committed_digest: agent_input");
});

// #795: what is checked is what is returned, and no code of the caller's runs.
describe("buildDisclosureEnvelope owns what it checks", () => {
  const fixture = async () => {
    const input = decodeStrictJson(
      readFileSync(
        resolve(root, "pos-disclosure-envelope-nested-input", "input.json"),
      ),
    );
    const wrapper = asJsonObject(asJsonObject(input)?.envelope)!;
    const capsule = asJsonObject(wrapper.capsule)!;
    const preimage = { outer: { items: ["one"] } };
    const compute = asJsonObject(
      asJsonObject(capsule.model_attestation)?.compute_attestation,
    )!;
    compute.agent_input_digest = await jsonDigest(preimage);
    capsule.capsule_id = await computeCapsuleId(capsule);
    return { capsule, compute, preimage };
  };

  it("returns the values it verified when the caller changes them meanwhile", async () => {
    const { capsule, compute, preimage } = await fixture();
    const committed = compute.agent_input_digest;
    const building = buildDisclosureEnvelope(capsule, {
      agent_input: preimage,
    });
    preimage.outer.items[0] = "changed";
    compute.agent_input_digest = "0".repeat(64);
    const envelope = await building;
    expect(envelope.disclosures.agent_input).toEqual({
      outer: { items: ["one"] },
    });
    expect(
      resolveDisclosurePath(
        envelope.capsule,
        disclosureEligibleFields.agent_input,
      ),
    ).toBe(committed);
    expect((await verifyDisclosureEnvelope(envelope)).ok).toBe(true);
  });

  const committing = async (preimage: ParsedJson) => {
    const { capsule, compute } = await fixture();
    compute.agent_input_digest = await jsonDigest(preimage);
    capsule.capsule_id = await computeCapsuleId(capsule);
    return capsule;
  };

  it("refuses an array whose hole an extra property makes up for", async () => {
    // Copied without its length this would be ["one"], which is committed.
    const sparse = Object.assign(["one"], { extra: "x" });
    sparse.length = 2;
    for (const committed of [["one"], ["one", "x"]])
      await expect(
        buildDisclosureEnvelope(await committing(committed), {
          agent_input: sparse,
        }),
      ).rejects.toThrow("disclosure_mismatch: agent_input");
  });

  it("keeps an array index that is not enumerable", async () => {
    const preimage = ["one", "two"];
    Object.defineProperty(preimage, 1, { enumerable: false });
    const envelope = await buildDisclosureEnvelope(
      await committing(["one", "two"]),
      { agent_input: preimage },
    );
    expect(envelope.disclosures.agent_input).toEqual(["one", "two"]);
    await expect(
      buildDisclosureEnvelope(await committing(["one"]), {
        agent_input: preimage,
      }),
    ).rejects.toThrow("disclosure_mismatch: agent_input");
  });

  it("never runs a getter or a toJSON", async () => {
    const { capsule, preimage } = await fixture();
    let ran = 0;
    const getter = (value: unknown) => ({
      enumerable: true,
      get: () => {
        ran += 1;
        return value;
      },
    });
    await expect(
      buildDisclosureEnvelope(
        capsule,
        Object.defineProperty({}, "agent_input", getter(preimage)),
      ),
    ).rejects.toThrow("disclosure_mismatch: agent_input");
    await expect(
      buildDisclosureEnvelope(capsule, {
        agent_input: Object.defineProperty({}, "outer", getter(preimage.outer)),
      }),
    ).rejects.toThrow("disclosure_mismatch: agent_input");
    await expect(
      buildDisclosureEnvelope(capsule, {
        agent_input: {
          ...preimage,
          toJSON: () => (ran += 1),
        } as unknown as ParsedJson,
      }),
    ).rejects.toThrow("disclosure_mismatch: agent_input");
    await expect(
      buildDisclosureEnvelope(
        Object.defineProperty({ ...capsule }, "extra", getter(1)),
        { agent_input: preimage },
      ),
    ).rejects.toThrow("disclosure_mismatch: capsule");
    expect(ran).toBe(0);
  });
});
