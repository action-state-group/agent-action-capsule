import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  computeCapsuleId,
  decodeStrictJson,
  jcs,
  verifyClass1,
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

// The provenance-mode corpus: every bare-Capsule case runs here on ok,
// capsule_id, derived assurance and findings, check 9 included. Store cases
// (`{"ledger": [...]}`) exercise the duplicates-collapse pass, which
// verifyStore does not implement, and are skipped.
describe("provenance_mode corpus", () => {
  const pmRoot = resolve(root, "..", "..", "provenance-mode-vectors");
  const pmManifest = JSON.parse(
    readFileSync(resolve(pmRoot, "vectors.json"), "utf8"),
  ) as { cases: Array<{ name: string }> };
  const bare = pmManifest.cases.filter(
    (item) =>
      !(
        "ledger" in
        (JSON.parse(
          readFileSync(resolve(pmRoot, item.name, "input.json"), "utf8"),
        ) as object)
      ),
  );
  it("has cases", () => expect(bare.length).toBeGreaterThan(20));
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
