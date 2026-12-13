// A runtime with no Ed25519 reaches no strict verdict, so the page reads the
// plain claims. Ed25519 is reported missing here; everything else is real.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it, vi } from "vitest";

vi.mock("../src/json.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../src/json.js")>()),
  probeEd25519: async () => false,
}));

const { pageModel } = await import("./helpers/page-model.js");
const { bundleDrawable, bundleVerified } = await import(
  "../src/verification-page.js"
);
const { sealEvidenceBundle } = await import("./helpers/sealed-bundle.js");
const { VERIFICATION_BANNER_LINES } = await import(
  "../src/verification-page.js"
);
const { verifyBundle } = await import("../src/bundle.js");
const {
  brokenCheckpoint,
  emptyHistory,
  failingEmptyHistories,
  signedEmptyHistory,
  vectorBundle,
} = await import("./helpers/verifier-batch.js");

type Obj = Record<string, unknown>;
const SOURCE = () =>
  JSON.parse(
    readFileSync(
      resolve(process.cwd(), "test", "testdata", "result-root-bundle.json"),
      "utf8",
    ),
  ) as Obj;
const sealed = () =>
  sealEvidenceBundle(SOURCE(), {
    signCheckpoint: true,
    uncheckpointed: ["day-2"],
  });
const memberships = (bundle: Obj) =>
  (bundle.completeness_certificate as { memberships: Record<string, Obj> })
    .memberships;
const membershipCheck = (model: Awaited<ReturnType<typeof pageModel>>) =>
  model.page.checks.find((c) => c.name === "Per-record membership")!.status;

describe("no Ed25519: a record bound to no log position (#917)", () => {
  it("with no membership entry reads incomplete, everywhere", async () => {
    const { bundle, ids } = await sealed();
    const model = await pageModel(bundle);
    expect(model.context.strict).toBeUndefined();
    expect(model.banner.state).toBe("incomplete");
    expect(model.banner.verdict).toBe("incomplete");
    expect(model.banner.refusal).toBeUndefined();
    expect(model.banner.detail).toContain(
      "is sealed, not yet checkpointed (bound to no log position).",
    );
    expect(model.page.checkLists.failed).not.toContain("membership");
    expect(model.page.checkLists.notChecked).toContain("membership");
    expect(membershipCheck(model)).toBe("not_checked");
    expect(
      model.page.records.find((r) => r.capsuleId === ids["day-2"])?.status,
    ).toBe("uncheckpointed");
  });

  it("under an unsigned checkpoint is drawn, and not verified (#910)", async () => {
    const { bundle } = await sealEvidenceBundle(SOURCE(), {
      uncheckpointed: ["day-2"],
    });
    const model = await pageModel(bundle);
    expect(model.context.strict).toBeUndefined();
    expect(model.banner.state).toBe("incomplete");
    expect(model.banner.refusal).toBeUndefined();
    expect(bundleDrawable(model.context.verification)).toBe(true);
    expect(bundleVerified(model.context.verification)).toBe(false);
  });

  it.each([
    ["an unsigned", false],
    ["a signed", true],
  ])(
    "under %s checkpoint, a failed category coverage refuses and names itself (#951)",
    async (_name, signCheckpoint) => {
      const { bundle } = await sealEvidenceBundle(SOURCE(), { signCheckpoint });
      const model = await pageModel({ ...bundle, category_coverage: null });
      const { verification } = model.context;
      expect(bundleDrawable(verification)).toBe(false);
      expect(bundleVerified(verification)).toBe(false);
      expect(model.banner.state).toBe("failed");
      expect(model.banner.detail).toContain("category_coverage");
      expect(model.page.checkLists.failed).not.toContain("membership");
    },
  );

  it("under a checkpoint nothing here can check, names category coverage and keeps membership (#951)", async () => {
    const { bundle } = (
      JSON.parse(
        readFileSync(
          resolve(
            process.cwd(),
            "..",
            "vectors",
            "bundle",
            "strict",
            "vectors.json",
          ),
          "utf8",
        ),
      ) as { checkpoint_outcomes: { cases: { id: string; bundle: Obj }[] } }
    ).checkpoint_outcomes.cases.find((c) => c.id === "ml-dsa-no-key-list")!;
    const model = await pageModel({ ...bundle, category_coverage: null });
    const { verification } = model.context;
    expect(verification.perRecordMembership).toEqual({
      status: "withheld",
      findings: ["checkpoint_unverified"],
    });
    expect(bundleDrawable(verification)).toBe(false);
    expect(model.banner.detail).toContain("category_coverage");
    expect(model.page.checkLists.failed).not.toContain("membership");
  });

  it("with a malformed membership entry reads failed", async () => {
    const { bundle, ids } = await sealed();
    memberships(bundle)[ids["day-2"]!] = { log_coordinates: "bad" };
    const model = await pageModel(bundle);
    expect(model.banner.state).toBe("failed");
    expect(model.page.checkLists.failed).toContain("membership");
    expect(membershipCheck(model)).toBe("fail");
    expect(
      model.page.records.find((r) => r.capsuleId === ids["day-2"])?.status,
    ).toBe("membership_invalid");
  });

  it("beside a broken proof reads failed", async () => {
    const { bundle } = await sealed();
    const member = Object.values(memberships(bundle))[0]!;
    (member.inclusion_proof as { leaf_index: number }).leaf_index += 1;
    const model = await pageModel(bundle);
    expect(model.banner.state).toBe("failed");
    expect(model.page.checkLists.failed).toContain("membership");
    expect(membershipCheck(model)).toBe("fail");
  });
});

describe("no Ed25519: a producer selection stays held back (#917)", () => {
  it("is not drawn", async () => {
    const bundle = vectorBundle("strict", "incomplete-producer-selected");
    delete (bundle.records as Obj[])[0]!.signature;
    const { context, banner } = await pageModel(bundle);
    expect(bundleVerified(context.verification)).toBe(false);
    expect(bundleDrawable(context.verification)).toBe(false);
    expect(banner.refusal).toBeDefined();
  });
});

describe("no Ed25519: an empty history (#925)", () => {
  it("unsigned reads no history", async () => {
    const { context, banner } = await pageModel(emptyHistory());
    expect(context.strict).toBeUndefined();
    expect(bundleDrawable(context.verification)).toBe(true);
    expect(banner.line).toBe("No history: this log holds no records");
    expect(banner.checkpoint).toBe("absent");
  });

  it("validly signed reads no history since the signed time", async () => {
    const bundle = signedEmptyHistory();
    const { banner, page } = await pageModel(bundle);
    expect(banner.checkpoint).toBe("verified");
    expect(banner.detail).toContain(
      `No history as of ${(bundle.checkpoint as Obj).timestamp as string}`,
    );
    expect(page.checkLists.page).toContain("checkpoint-signature");
  });

  it.each(failingEmptyHistories())(
    "%s is refused, and the lists agree",
    async (name, bundle) => {
      const model = await pageModel(bundle);
      expect(bundleDrawable(model.context.verification)).toBe(false);
      expect(bundleVerified(model.context.verification)).toBe(false);
      expect(bundleDrawable(await verifyBundle(bundle))).toBe(false);
      expect(model.banner.state).toBe("failed");
      expect(model.banner.line).not.toBe(VERIFICATION_BANNER_LINES.noHistory);
      expect(model.banner.refusal).toBeDefined();
      const failedSummaries = model.page.checks
        .filter((c) => c.status === "fail")
        .map((c) => c.name);
      if (name === "a failed composed/v1 extension")
        expect(model.page.checkLists.failed).toContain("composed");
      else if (name === "a null checkpoint signature") {
        expect(model.page.checkLists.failed).toContain("closure");
        expect(failedSummaries).toContain("Graph closure");
      } else expect(failedSummaries).toContain("Bundle digest");
      expect(model.page.checks.map((c) => c.result)).not.toContain(
        "no history to check here",
      );
    },
  );

  it("with a broken checkpoint signature is refused", async () => {
    const { context, banner, page } = await pageModel(
      brokenCheckpoint(signedEmptyHistory()),
    );
    expect(bundleDrawable(context.verification)).toBe(false);
    expect(banner.state).toBe("failed");
    expect(banner.checkpoint).toBe("invalid");
    expect(banner.refusal).toBeDefined();
    expect(page.checkLists.failed).toContain("checkpoint-signature");
  });
});
