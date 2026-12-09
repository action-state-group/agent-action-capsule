import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { sealEvidenceBundle, TEST_KEYS } from "./helpers/sealed-bundle.js";

// @action-state-group/cll is an optional peer: the package must load and
// verify without it, and a cll-backed function must say what is missing.

const SOURCE = {
  root: "deal",
  records: [
    { capsule_id: "act", key_id: TEST_KEYS.a },
    {
      capsule_id: "deal",
      key_id: TEST_KEYS.a,
      chain: { parent_capsule_id: "act", relation: "derived_from" },
    },
  ],
  disclosures: {
    act: { agent_output: { step: "act", amount: 1 } },
    deal: { agent_input: { spec_version: "x-example-deal/v0", step: "open" } },
  },
};

/** Make `import("@action-state-group/cll")` fail as it does when not installed. */
function withoutCll(): void {
  vi.resetModules();
  vi.doMock("@action-state-group/cll", () => {
    throw new Error("Cannot find package '@action-state-group/cll'");
  });
}

afterEach(() => {
  vi.doUnmock("@action-state-group/cll");
  vi.resetModules();
});

const claimsOf = (result: unknown): Record<string, any> =>
  result as Record<string, any>;

describe("without @action-state-group/cll", () => {
  it("loads every entry point", async () => {
    withoutCll();
    for (const path of [
      "../src/index.js",
      "../src/browser.js",
      "../src/bundle.js",
      "../src/core.js",
    ])
      await expect(import(path)).resolves.toBeDefined();
  });

  it("verifies a Bundle with no checkpoint or certificate", async () => {
    const { bundle } = await sealEvidenceBundle(SOURCE);
    const plain: Record<string, unknown> = { ...bundle };
    delete plain.checkpoint;
    delete plain.completeness_certificate;
    withoutCll();
    const { verifyBundle } = await import("../src/bundle.js");
    const result = claimsOf(await verifyBundle(plain));
    expect(result.graphClosure.status).toBe("pass");
    expect(result.intervalCoverage).toEqual({
      status: "withheld",
      findings: ["completeness_evidence_absent"],
    });
    expect(JSON.stringify(result)).not.toContain("verifier_unavailable");
  });

  it("fails a well-formed certificate closed, never as pass or invalid", async () => {
    const { bundle } = await sealEvidenceBundle(SOURCE, {
      signCheckpoint: true,
    });
    withoutCll();
    const { verifyBundle } = await import("../src/bundle.js");
    const unavailable = {
      status: "fail",
      findings: ["completeness_verifier_unavailable"],
    };
    for (const options of [undefined, { strict: true as const }]) {
      const result = claimsOf(await verifyBundle(bundle, options));
      expect(result.intervalCoverage).toEqual(unavailable);
      expect(result.perRecordMembership).toEqual(unavailable);
      const text = JSON.stringify(result);
      expect(text).not.toContain("completeness_certificate_invalid");
      expect(text).not.toContain("range_proof_invalid");
    }
  });

  it("withholds a producer-selected Bundle's membership", async () => {
    const dir = resolve(
      process.cwd(),
      "..",
      "vectors",
      "bundle",
      "certificate-mode",
    );
    const { cases } = JSON.parse(
      readFileSync(resolve(dir, "vectors.json"), "utf8"),
    ) as { cases: { id: string; bundle: unknown }[] };
    const bundle = cases.find(
      (c) => c.id === "incomplete-producer-selected-padded-log",
    )!.bundle;
    withoutCll();
    const { verifyBundle } = await import("../src/bundle.js");
    for (const options of [undefined, { strict: true as const }]) {
      const result = claimsOf(await verifyBundle(bundle, options));
      expect(result.perRecordMembership.status).toBe("withheld");
      expect(result.perRecordMembership.findings).toContain(
        "membership_verifier_unavailable",
      );
    }
  });

  it("names the missing peer before reading a proof source's backend", async () => {
    withoutCll();
    const { proofSourceFromCll } = await import("../src/bundle.js");
    const loadCll = vi.fn(async () => {
      throw new Error("backend read");
    });
    await expect(
      proofSourceFromCll({ loadCll } as never, {} as never).checkpoint(),
    ).rejects.toThrow(/@action-state-group\/cll/u);
    expect(loadCll).not.toHaveBeenCalled();
  });

  it("names the missing peer where cll is the only way to answer", async () => {
    withoutCll();
    const { verifyRetainedHead } = await import("../src/retained-head.js");
    const { verifyParentLogWitness } = await import("../src/parent-witness.js");
    const { buildEvidenceBundle, proofSourceFromCll, BundleBuildError } =
      await import("../src/bundle.js");
    const { CllUnavailableError } = await import("../src/cll.js");
    const head = { size: 1, root: "0".repeat(64) };
    await expect(verifyRetainedHead(head, head)).rejects.toThrow(
      /@action-state-group\/cll/u,
    );
    // No retained head still answers "not present" without cll.
    await expect(verifyRetainedHead(undefined, head)).resolves.toMatchObject({
      status: "not_present",
    });
    const signed = {
      log_id: "l",
      mmr_size: 1,
      root: "0".repeat(64),
      key_id: "k",
      timestamp: "t",
      prev_size: 0,
      prev_root: "0".repeat(64),
    };
    await expect(
      verifyParentLogWitness({}, signed, new Uint8Array(1)),
    ).rejects.toBeInstanceOf(CllUnavailableError);
    await expect(buildEvidenceBundle({} as never, {} as never)).rejects.toThrow(
      BundleBuildError,
    );
    await expect(
      proofSourceFromCll(
        { loadCll: async () => ({ nodes: [] }) } as never,
        {} as never,
      ).checkpoint(),
    ).rejects.toThrow(/@action-state-group\/cll/u);
  });
});

describe("with @action-state-group/cll", () => {
  it("verifies the sealed Bundle's completeness from the MMR", async () => {
    const { bundle } = await sealEvidenceBundle(SOURCE, {
      signCheckpoint: true,
    });
    const { verifyBundle } = await import("../src/bundle.js");
    const text = JSON.stringify(await verifyBundle(bundle, { strict: true }));
    expect(text).not.toContain("verifier_unavailable");
    expect(text).not.toContain("range_proof_invalid");
  });
});
