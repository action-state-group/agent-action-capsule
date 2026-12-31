import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  computeCapsuleId,
  decodeFragment,
  decodeStrictJson,
  encodeFragment,
  jcs,
  JsonNumber,
  verifyBundle,
  verifyClass1,
  verifyDisclosureEnvelope,
  verifyStore,
  type ParsedJson,
} from "../src/index.js";

const root = resolve(import.meta.dirname, "..", "..", "vectors", "capsule");
const manifest = JSON.parse(
  readFileSync(resolve(root, "vectors.json"), "utf8"),
) as { cases: Array<{ name: string; kind: string }> };
const readExpected = (name: string) =>
  JSON.parse(readFileSync(resolve(root, name, "expected.json"), "utf8")) as {
    capsule_id_recomputed?: string;
    canonical_preimages?: { capsule_id?: string };
    same_capsule_id_as?: string;
  };
// Excluded from the capsule_id preimage: capsule_id and the local-only
// Producer Envelope fields.
const preimageExcluded = new Set(["capsule_id", "signature", "key_id"]);
// A finding as the corpus pins it: check number and severity as well as code,
// as the Rust runner compares them, so a finding raised at the wrong check or
// severity is a mismatch.
type PinnedFinding = {
  code: string;
  check?: number | null;
  severity: string;
};
const pinned = (findings: readonly PinnedFinding[]) =>
  findings.map((finding) => [
    finding.check ?? null,
    finding.severity,
    finding.code,
  ]);
it("reports the retention that was declared when it was called", async () => {
  const name = "pos-retention-declared";
  const input = decodeStrictJson(
    readFileSync(resolve(root, name, "input.json")),
  ) as { references: { retention: { declarant: string } }[] };
  const running = verifyClass1(input as unknown as ParsedJson);
  input.references[0]!.retention.declarant = "someone else";
  expect((await running).declaredRetention![0]!.declarant).toBe("ACME-CO");
});

describe("complete upstream AAC corpus", () => {
  for (const item of manifest.cases)
    it(item.name, async () => {
      const input = decodeStrictJson(
        readFileSync(resolve(root, item.name, "input.json")),
      );
      const expected = JSON.parse(
        readFileSync(resolve(root, item.name, "expected.json"), "utf8"),
      ) as {
        ok?: boolean;
        capsule_id_recomputed?: string;
        exception?: string | null;
        derived?: Record<string, string>;
        declared_retention?: unknown[];
        findings?: PinnedFinding[];
        results?: Array<{
          ok: boolean;
          capsule_id_recomputed?: string;
          declared_retention?: unknown[];
          findings: PinnedFinding[];
        }>;
      };
      const extra = readExpected(item.name);
      const preimage = extra.canonical_preimages?.capsule_id;
      const record = input as Record<string, ParsedJson>;
      if (preimage !== undefined && !("ledger" in record)) {
        // Spec-derived literal RFC 8785 bytes, not only their digest.
        const body = Object.fromEntries(
          Object.entries(record).filter(([k]) => !preimageExcluded.has(k)),
        );
        expect(new TextDecoder().decode(jcs(body))).toBe(preimage);
      }
      if (extra.same_capsule_id_as !== undefined)
        expect(extra.capsule_id_recomputed).toBe(
          readExpected(extra.same_capsule_id_as).capsule_id_recomputed,
        );
      if (item.kind === "canonical") {
        if (expected.exception !== null)
          await expect(
            computeCapsuleId(input as Record<string, ParsedJson>),
          ).rejects.toThrow();
        else
          expect(
            await computeCapsuleId(input as Record<string, ParsedJson>),
          ).toBe(expected.capsule_id_recomputed);
        return;
      }
      if (item.kind === "store") {
        const ledger = (input as { ledger: ParsedJson[] }).ledger;
        const actual = await verifyStore(ledger);
        expect(actual.map((result) => result.ok)).toEqual(
          expected.results!.map((result) => result.ok),
        );
        expect(actual.map((result) => result.capsuleId ?? null)).toEqual(
          expected.results!.map((result) => result.capsule_id_recomputed),
        );
        expect(actual.map((result) => result.declaredRetention)).toEqual(
          expected.results!.map((result) => result.declared_retention),
        );
        expect(actual.map((result) => pinned(result.findings))).toEqual(
          expected.results!.map((result) => pinned(result.findings)),
        );
        return;
      }
      const actual = await verifyClass1(input);
      expect(actual.ok).toBe(expected.ok);
      expect(actual.capsuleId ?? null).toBe(
        expected.capsule_id_recomputed ?? null,
      );
      expect(actual.assurance).toEqual(expected.derived);
      expect(actual.declaredRetention).toEqual(expected.declared_retention);
      expect(pinned(actual.findings)).toEqual(pinned(expected.findings ?? []));
      // An effect_mode overclaim names the mode the result carries.
      for (const finding of actual.findings)
        if (
          finding.code === "assurance_overclaim" &&
          finding.detail.includes("effect_mode")
        )
          expect(finding.detail).toContain(
            `derived ${JSON.stringify(actual.assurance?.effect_mode)}`,
          );
    });
});

// ParsedJson has no plain numbers, but an object read with JSON.parse does.
describe("a record that holds plain JavaScript numbers", () => {
  const withMember = (value: unknown) => {
    const record = JSON.parse(
      readFileSync(
        resolve(root, "pos-executed-confirmed", "input.json"),
        "utf8",
      ),
    ) as Record<string, ParsedJson>;
    record.x_note = { values: [value] } as unknown as ParsedJson;
    return record;
  };
  const codes = (findings: readonly { code: string; severity: string }[]) =>
    findings.filter((f) => f.severity === "error").map((f) => f.code);

  for (const [value, code] of [
    [1.5, "float_in_digest_field"],
    [1e-7, "float_in_digest_field"],
    [NaN, "float_in_digest_field"],
    [Infinity, "float_in_digest_field"],
    [2 ** 53, "unsafe_integer_in_digest_field"],
    [-(2 ** 53), "unsafe_integer_in_digest_field"],
    [1e21, "unsafe_integer_in_digest_field"],
  ] as const)
    it(`is refused for ${value}`, async () => {
      const record = withMember(value);
      const result = await verifyClass1(record);
      expect(result.ok).toBe(false);
      expect(result.capsuleId).toBeUndefined();
      expect(codes(result.findings)).toEqual([code]);
      expect(result.findings.find((f) => f.code === code)?.detail).toContain(
        "x_note.values[0]",
      );
      const [stored] = await verifyStore([record]);
      expect(stored!.ok).toBe(false);
      const disclosed = await verifyDisclosureEnvelope({ capsule: record });
      expect(disclosed.ok).toBe(false);
      expect(disclosed.capsuleResult.ok).toBe(false);
    });

  it("is refused when another member changed as well", async () => {
    for (const value of [1.5, 2 ** 53]) {
      const record = withMember(value);
      record.operator = "another-operator";
      const result = await verifyClass1(record);
      expect(result.ok).toBe(false);
      expect(result.capsuleId).toBeUndefined();
    }
  });

  it("reads safe integers as before", async () => {
    for (const value of [0, -0, 7, Number.MAX_SAFE_INTEGER]) {
      const record = withMember(value);
      record.capsule_id = await computeCapsuleId(record);
      const result = await verifyClass1(record);
      expect(result.ok).toBe(true);
      expect(result.capsuleId).toBe(record.capsule_id);
    }
  });

  it("names any other value that has no canonical form", async () => {
    for (const value of [
      undefined,
      1n,
      () => 1,
      Symbol("x"),
      new Date(0),
      Array(1),
      new JsonNumber("bad"),
    ]) {
      const result = await verifyClass1(withMember(value));
      expect(result.ok).toBe(false);
      expect(codes(result.findings)).toEqual(["capsule_id_uncomputable"]);
    }
  });
});

describe("a record whose object changes under the check", () => {
  const good = () =>
    decodeStrictJson(
      readFileSync(resolve(root, "pos-executed-confirmed", "input.json")),
    ) as Record<string, ParsedJson>;

  it("is not ok without its ID when a member reads differently", async () => {
    for (let same = 0; same < 8; same++) {
      const record = good();
      let reads = 0;
      Object.defineProperty(record, "canonicalization_id", {
        enumerable: true,
        get: () => (reads++ < same ? "jcs" : "other"),
      });
      const result = await verifyClass1(record);
      if (result.ok) expect(result.capsuleId).toBe(record.capsule_id);
      else expect(result.findings).not.toEqual([]);
    }
  });

  it("does not take an inherited member for the record's own", async () => {
    const own = good();
    delete own.capsule_id;
    const record = Object.assign(
      Object.create({ capsule_id: "0".repeat(64) }) as typeof own,
      own,
    );
    const result = await verifyClass1(record);
    expect(result.ok).toBe(false);
    expect(result.findings.map((f) => f.code)).toContain(
      "missing_required_field",
    );
  });

  it("does not take a member of Object.prototype for the record's own", async () => {
    const record = good();
    delete record.capsule_id;
    const everyObject = Object.prototype as { capsule_id?: string };
    everyObject.capsule_id = "0".repeat(64);
    try {
      expect((await verifyClass1(record)).ok).toBe(false);
      expect((await verifyStore([record]))[0]!.ok).toBe(false);
    } finally {
      delete everyObject.capsule_id;
    }
  });

  it("reads each member once", async () => {
    const record = good();
    const id = record.capsule_id;
    let reads = 0;
    Object.defineProperty(record, "capsule_id", {
      enumerable: true,
      get: () => (reads++ === 0 ? "0".repeat(64) : id),
    });
    expect((await verifyClass1(record)).ok).toBe(false);
    expect(reads).toBe(1);

    const grows = good();
    let first = true;
    Object.defineProperty(grows, "x_note", {
      enumerable: true,
      get: () => (first ? ((first = false), null) : grows),
    });
    expect((await verifyClass1(grows)).ok).toBe(false);
  });

  it("compares the ID the record had when it was given", async () => {
    const record = good();
    record.capsule_id = "0".repeat(64);
    const pending = verifyClass1(record);
    delete record.capsule_id;
    const result = await pending;
    expect(result.ok).toBe(false);
    expect(result.findings.map((f) => f.code)).toContain("capsule_id_mismatch");
  });
});

// The corpus test compares codes. These cases also name the member at fault, in
// the same words in every implementation.
describe("the detail of a wrong member type", () => {
  const typeDetails = (findings: readonly { code: string; detail: string }[]) =>
    findings
      .filter(
        ({ code }) =>
          code.startsWith("field_not_") ||
          code.endsWith("_not_string") ||
          code === "reference_log_coordinates_malformed",
      )
      .map(({ detail }) => detail);
  for (const { name } of manifest.cases.filter(({ name }) =>
    name.startsWith("neg-field-"),
  ))
    it(name, async () => {
      const input = decodeStrictJson(
        readFileSync(resolve(root, name, "input.json")),
      );
      const { findings } = JSON.parse(
        readFileSync(resolve(root, name, "expected.json"), "utf8"),
      ) as { findings: { code: string; detail: string }[] };
      const want = typeDetails(findings);
      expect(want).not.toEqual([]);
      expect(typeDetails((await verifyClass1(input)).findings)).toEqual(want);
    });
});

// decodeFragment turns a Bundle's integers into plain numbers and leaves every
// other number a JsonNumber.
it("reads the integers of a record out of a Bundle", async () => {
  const text = readFileSync(
    resolve(root, "pos-typed-members", "input.json"),
    "utf8",
  );
  const record = decodeStrictJson(new TextEncoder().encode(text)) as {
    capsule_id: string;
  };
  const read = decodeFragment(encodeFragment({ records: [record] })) as {
    records: [ParsedJson];
  };
  expect((await verifyClass1(read.records[0])).ok).toBe(true);
  const { capsuleResults } = await verifyBundle(read);
  expect(capsuleResults[record.capsule_id]?.findings).toEqual([]);

  const codes = async (ttl: string) => {
    const changed = text.replace(
      /"ttl_seconds": \d+/u,
      `"ttl_seconds": ${ttl}`,
    );
    const { records } = decodeFragment(
      Buffer.from(`{"records":[${changed}]}`).toString("base64url"),
    ) as { records: [ParsedJson] };
    return (await verifyClass1(records[0])).findings.map(({ code }) => code);
  };
  expect(await codes("-0")).not.toContain("field_not_integer");
  for (const ttl of ["1.0", "1e3", '"3600"', "true"])
    expect(await codes(ttl)).toContain("field_not_integer");
});

// The provenance-mode corpus: every bare-Capsule case runs here on ok,
// capsule_id, derived assurance and findings, check 9 included, and every store
// case (`{"ledger": [...]}`) on the same for each of its Capsules.
describe("provenance_mode corpus", () => {
  const pmRoot = resolve(root, "..", "..", "provenance-mode-vectors");
  const pmManifest = JSON.parse(
    readFileSync(resolve(pmRoot, "vectors.json"), "utf8"),
  ) as { cases: Array<{ name: string }> };
  const isStore = (item: { name: string }): boolean =>
    "ledger" in
    (JSON.parse(
      readFileSync(resolve(pmRoot, item.name, "input.json"), "utf8"),
    ) as object);
  const bare = pmManifest.cases.filter((item) => !isStore(item));
  const stores = pmManifest.cases.filter(isStore);
  it("has cases", () => {
    expect(bare.length).toBeGreaterThan(20);
    expect(stores.length).toBeGreaterThanOrEqual(4);
  });
  for (const item of stores)
    it(item.name, async () => {
      const { ledger } = decodeStrictJson(
        readFileSync(resolve(pmRoot, item.name, "input.json")),
      ) as { ledger: ParsedJson[] };
      const { results } = JSON.parse(
        readFileSync(resolve(pmRoot, item.name, "expected.json"), "utf8"),
      ) as {
        results: Array<{
          ok: boolean;
          capsule_id_recomputed: string;
          derived: Record<string, string>;
          findings: unknown[];
        }>;
      };
      const actual = await verifyStore(ledger);
      expect(
        actual.map(({ ok, capsuleId, assurance, findings }) => ({
          ok,
          capsule_id_recomputed: capsuleId,
          derived: assurance,
          findings,
        })),
      ).toEqual(
        results.map(({ ok, capsule_id_recomputed, derived, findings }) => ({
          ok,
          capsule_id_recomputed,
          derived,
          findings,
        })),
      );
    });

  it("collapses nothing over a parent that does not recompute", async () => {
    const { ledger } = decodeStrictJson(
      readFileSync(
        resolve(pmRoot, "pos-chain-duplicates-collapsed-once", "input.json"),
      ),
    ) as { ledger: Array<Record<string, ParsedJson>> };
    ledger[0]!.operator = "changed";
    const [, duplicate] = await verifyStore(ledger);
    const codes = duplicate!.findings.map((finding) => finding.code);
    expect(codes).toContain("chain_parent_invalid");
    expect(codes).not.toContain("duplicate_collapsed");
  });
  for (const item of bare)
    it(item.name, async () => {
      const input = decodeStrictJson(
        readFileSync(resolve(pmRoot, item.name, "input.json")),
      );
      const expected = JSON.parse(
        readFileSync(resolve(pmRoot, item.name, "expected.json"), "utf8"),
      ) as {
        ok: boolean;
        capsule_id_recomputed: string;
        derived: Record<string, string>;
        findings: Array<{ code: string }>;
      };
      const actual = await verifyClass1(input);
      expect(actual.ok).toBe(expected.ok);
      expect(actual.capsuleId).toBe(expected.capsule_id_recomputed);
      expect(actual.assurance).toEqual(expected.derived);
      expect(actual.findings.map((finding) => finding.code)).toEqual(
        expected.findings.map((finding) => finding.code),
      );
    });
});

describe("reference parity edge cases", () => {
  const fixture = (): Record<string, ParsedJson> =>
    decodeStrictJson(
      readFileSync(resolve(root, "pos-executed-confirmed", "input.json")),
    ) as Record<string, ParsedJson>;

  it("checks effect_attestation presence independently of its type", async () => {
    const capsule = fixture();
    const effect = capsule.effect as Record<string, ParsedJson>;
    effect.effect_attestation = decodeStrictJson("1");
    expect(
      (await verifyClass1(capsule)).findings.some(
        (finding) => finding.code === "effect_attestation_missing",
      ),
    ).toBe(false);

    effect.status = "planned";
    expect(
      (await verifyClass1(capsule)).findings.some(
        (finding) => finding.code === "effect_attestation_present",
      ),
    ).toBe(true);
  });

  it("treats a null effect_attestation as absent like the references", async () => {
    const capsule = fixture();
    const effect = capsule.effect as Record<string, ParsedJson>;
    effect.effect_attestation = null;
    expect(
      (await verifyClass1(capsule)).findings.some(
        (finding) => finding.code === "effect_attestation_missing",
      ),
    ).toBe(true);

    effect.status = "planned";
    expect(
      (await verifyClass1(capsule)).findings.some(
        (finding) => finding.code === "effect_attestation_present",
      ),
    ).toBe(false);
  });

  it("does not attempt ID computation when the identity profile is invalid", async () => {
    for (const name of [
      "neg-float-in-digest-field",
      "neg-unsafe-integer-in-digest-field",
    ]) {
      const capsule = decodeStrictJson(
        readFileSync(resolve(root, name, "input.json")),
      ) as Record<string, ParsedJson>;
      capsule.format_version = "4";
      capsule.canonicalization_id = decodeStrictJson("4");
      const codes = (await verifyClass1(capsule)).findings.map(
        (finding) => finding.code,
      );
      expect(codes).toContain("canonicalization_id_not_string");
      expect(codes).not.toContain("capsule_id_uncomputable");
    }
  });

  it.each([
    ["1", "jcs", "unsupported_format_version"],
    ["2", undefined, "unsupported_format_version"],
    ["2", null, "unsupported_format_version"],
    ["3", "jcs", "unsupported_format_version"],
    ["4", undefined, "canonicalization_id_missing"],
    ["4", null, "canonicalization_id_not_string"],
    ["4", "", "canonicalization_profile_mismatch"],
    ["4", "jcs-n", "canonicalization_profile_mismatch"],
  ] as const)(
    "does not derive an ID finding for format %s and canonicalization %s",
    async (formatVersion, canonicalizationId, expectedCode) => {
      const capsule = fixture();
      capsule.format_version = formatVersion;
      if (canonicalizationId === undefined) delete capsule.canonicalization_id;
      else capsule.canonicalization_id = canonicalizationId;

      const result = await verifyClass1(capsule);
      const codes = result.findings.map((finding) => finding.code);
      expect(codes).toContain(expectedCode);
      expect(codes).not.toContain("capsule_id_uncomputable");
      expect(result.capsuleId).toBeUndefined();
    },
  );

  it("reports assurance overclaims when optional evidence is absent", async () => {
    const capsule = fixture();
    delete capsule.chain;
    delete capsule.cross_party;
    capsule.assurance = {
      attestation_mode: "anchored",
      ledger_mode: "anchored",
      cross_party_rung: "full_bilateral",
    };
    expect(
      (await verifyClass1(capsule)).findings.filter(
        (finding) => finding.code === "assurance_overclaim",
      ),
    ).toHaveLength(3);
  });

  it("matches reference disposition presence and type findings", async () => {
    const capsule = fixture();
    const disposition = capsule.disposition as Record<string, ParsedJson>;
    disposition.decision = decodeStrictJson("5");
    disposition.human_disposed = "not-a-boolean";
    const codes = (await verifyClass1(capsule)).findings.map(
      (finding) => finding.code,
    );
    expect(codes).not.toContain("missing_required_field");
    expect(codes).toContain("field_not_bool");

    delete disposition.human_disposed;
    const missingCodes = (await verifyClass1(capsule)).findings.map(
      (finding) => finding.code,
    );
    expect(missingCodes).toContain("field_not_bool");
    expect(missingCodes).not.toContain("missing_required_field");
  });
});
