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
const { brokenCheckpoint, emptyHistory, signedEmptyHistory, vectorBundle } =
  await import("./helpers/verifier-batch.js");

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
    expect(banner.line).toBe("No history: this log has no records to show");
    expect(banner.checkpoint).toBe("absent");
  });

  it("validly signed reads no history since the signed time", async () => {
    const bundle = signedEmptyHistory();
    const { banner, page } = await pageModel(bundle);
    expect(banner.checkpoint).toBe("verified");
    expect(banner.detail).toContain(
      `No history since ${(bundle.checkpoint as Obj).timestamp as string}`,
    );
    expect(page.checkLists.page).toContain("checkpoint-signature");
  });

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
