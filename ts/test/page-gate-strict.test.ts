import { readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  buildVerifiedBundleContext,
  decodeFragment,
  verifyBundle,
} from "../src/bundle.js";
import {
  bundleDrawable,
  bundleVerified,
  buildVerificationPageModel,
  UNVERIFIED_BUNDLE_REFUSAL,
  verificationBanner,
  verificationCheckLists,
} from "../src/verification-page.js";
import { sealEvidenceBundle } from "./helpers/sealed-bundle.js";

// A page never draws the records of a Bundle the strict checks call INVALID,
// and a caller never accepts one (#913). One exception: records that are not
// yet checkpointed, when nothing else failed.

type Obj = Record<string, unknown>;
interface Case {
  readonly id: string;
  readonly bundle: Obj;
}

const read = (...path: string[]) =>
  decodeFragment(
    readFileSync(resolve(process.cwd(), "..", ...path)).toString("base64url"),
  ) as { cases: Case[] };
const vector = (set: string, id: string): Obj =>
  structuredClone(
    read("vectors", "bundle", set, "vectors.json").cases.find(
      (c) => c.id === id,
    )!.bundle,
  );

async function page(bundle: unknown) {
  const context = await buildVerifiedBundleContext(bundle);
  return { context, banner: verificationBanner(context, []) };
}

async function expectRefused(bundle: unknown, failed: string) {
  const { context, banner } = await page(bundle);
  expect(context.strict?.verdict).toBe("INVALID");
  expect(bundleVerified(context.verification)).toBe(false);
  expect(bundleDrawable(context.verification)).toBe(false);
  expect(banner.state).toBe("failed");
  expect(banner.refusal).toBe(UNVERIFIED_BUNDLE_REFUSAL);
  expect(banner.detail).toContain(failed);
  // A strict result passed straight to the gate reads the same.
  const strict = await verifyBundle(bundle, { strict: true });
  expect(bundleVerified(strict)).toBe(false);
  expect(bundleDrawable(strict)).toBe(false);
}

describe("a strict INVALID refuses the page, whatever failed", () => {
  it.each([
    [
      "a producer signature",
      "strict",
      "neg-record-signature-wrong-key",
      "producer_signature_invalid",
    ],
    [
      "the signed checkpoint",
      "strict",
      "neg-checkpoint-field-differs-from-signed",
      "the checkpoint's fields do not match its signature",
    ],
    [
      "a witness receipt",
      "strict",
      "neg-witness-malformed",
      "witness_receipt_malformed",
    ],
    [
      "a category coverage property",
      "category-coverage",
      "neg-signature-wrong-key",
      "category_coverage",
    ],
  ])("%s", async (_name, set, id, failed) => {
    await expectRefused(vector(set, id), failed);
  });

  // The reproduction in #913: a good checkpoint, and a parent-log witness
  // block that does not name it.
  it("a parent-log witness that does not name this checkpoint", async () => {
    await expectRefused(
      vector("parent-log-witness", "neg-leaf-size"),
      "the chain to the parent log's witnessed checkpoint does not hold (parent_witness_leaf_does_not_name_this_checkpoint)",
    );
  });
});

const SOURCE = () =>
  JSON.parse(
    readFileSync(
      resolve(process.cwd(), "test", "testdata", "result-root-bundle.json"),
      "utf8",
    ),
  ) as Obj;

describe("records not yet checkpointed", () => {
  it("are accepted and drawn as incomplete when nothing else failed", async () => {
    const { bundle, ids } = await sealEvidenceBundle(SOURCE(), {
      signCheckpoint: true,
      uncheckpointed: ["day-2"],
    });
    const { context, banner } = await page(bundle);
    expect(context.strict?.verdict).toBe("INVALID");
    expect(context.strict?.refusals).toEqual([]);
    expect(bundleVerified(context.verification)).toBe(true);
    expect(bundleDrawable(context.verification)).toBe(true);
    expect(banner.state).toBe("incomplete");
    expect(banner.refusal).toBeUndefined();
    const model = buildVerificationPageModel(
      context.bundle,
      context.verification,
      undefined,
      { strict: context.strict! },
    );
    expect(model.checkLists.failed).toEqual([]);
    expect(model.checkLists.notChecked).toContain("membership");
    expect(model.checks.filter((c) => c.status === "fail")).toEqual([]);
    expect(
      model.records.find((r) => r.capsuleId === ids["day-2"])?.status,
    ).toBe("uncheckpointed");
  });

  it("are refused beside any other failure", async () => {
    const { bundle } = await sealEvidenceBundle(SOURCE(), {
      signCheckpoint: true,
      uncheckpointed: ["day-2"],
    });
    await expectRefused(
      { ...bundle, category_coverage: null },
      "category_coverage",
    );
  });

  it("are refused under a checkpoint no key covers", async () => {
    const { bundle } = await sealEvidenceBundle(SOURCE(), {
      signCheckpoint: true,
      uncheckpointed: ["day-2"],
    });
    const context = await buildVerifiedBundleContext(bundle, {
      checkpointKeys: [],
    });
    expect(context.strict?.refusals).toEqual(["per_record_membership"]);
    expect(bundleDrawable(context.verification)).toBe(false);
  });

  // A producer selection reads a record with no usable log_coordinates as
  // unbound: only one with no entry at all claims no position.
  it("a producer selection: no entry is accepted, a malformed one refused", async () => {
    const selected = vector("strict", "incomplete-producer-selected") as {
      completeness_certificate: { memberships: Record<string, Obj> };
    };
    const id = Object.keys(selected.completeness_certificate.memberships)[0]!;
    const absent = structuredClone(selected);
    delete absent.completeness_certificate.memberships[id];
    const accepted = await page(absent);
    expect(accepted.context.strict?.refusals).toEqual([]);
    expect(bundleVerified(accepted.context.verification)).toBe(true);
    expect(accepted.banner.state).toBe("incomplete");
    const malformed = structuredClone(selected);
    malformed.completeness_certificate.memberships[id]!.log_coordinates = "bad";
    await expectRefused(malformed, "membership_record_unbound");
  });
});

// Every shared Bundle: the gate is true only when the strict checks do not
// refuse it, and they refuse every INVALID but the one above.
describe("the gate agrees with the strict verdict on every vector", () => {
  const sets = readdirSync(resolve(process.cwd(), "..", "vectors", "bundle"), {
    withFileTypes: true,
  })
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name);
  const cases = sets.flatMap((set) => {
    try {
      return read("vectors", "bundle", set, "vectors.json")
        .cases.filter((c) => c.bundle !== undefined)
        .map((c) => [`${set}/${c.id}`, c.bundle] as const);
    } catch {
      return [];
    }
  });

  it("finds the vector sets", () => {
    expect(cases.length).toBeGreaterThan(80);
  });

  it.each(cases)("%s", async (_name, bundle) => {
    const { context } = await page(bundle);
    const strict = context.strict!;
    if (strict.verdict !== "INVALID") {
      expect(strict.refusals).toEqual([]);
      return;
    }
    if (strict.refusals.length === 0) {
      expect(
        strict.claims.filter((c) => c.status === "fail").map((c) => c.name),
      ).toEqual(["per_record_membership"]);
      return;
    }
    expect(bundleVerified(context.verification)).toBe(false);
    expect(bundleDrawable(context.verification)).toBe(false);
  });
});

describe("the two stated log_ids under a checkpoint no key covers", () => {
  const shared = JSON.parse(
    readFileSync(
      resolve(
        process.cwd(),
        "..",
        "python",
        "tests",
        "testdata",
        "bundle-checkpoint-outcome-cases.json",
      ),
      "utf8",
    ),
  ) as { cases: Case[] };

  it.each([
    "log-ids-same-number",
    "log-id-certificate-another-string",
    "log-id-certificate-missing",
    "eddsa-empty-key-list-log-ids-differ",
  ])("%s: the page says what was compared, not the signature", async (id) => {
    const context = await buildVerifiedBundleContext(
      shared.cases.find((c) => c.id === id)!.bundle,
      { checkpointKeys: [] },
    );
    const banner = verificationBanner(context, []);
    expect(banner.detail).toContain(
      "the checkpoint's log_id and the completeness certificate's must both be strings and equal (checkpoint_field_mismatch)",
    );
    expect(banner.detail).not.toContain("do not match its signature");
    const lists = verificationCheckLists(context.bundle, context.verification, {
      strict: context.strict!,
    });
    expect(lists.failed).not.toContain("checkpoint-signature");
    expect(lists.notChecked).toContain("checkpoint-signature");
  });
});
