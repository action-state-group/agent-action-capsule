import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

import { buildVerifiedBundleContext, verifyBundle } from "../src/bundle.js";
import {
  buildVerificationPageModel,
  bundleDrawable,
  bundleVerified,
  verificationBanner,
} from "../src/verification-page.js";
import { sealEvidenceBundle } from "./helpers/sealed-bundle.js";

const pair = { salt: "000102030405060708090a0b0c0d0e0f", value: "yes" };

async function page(mark: string) {
  const { bundle } = await sealEvidenceBundle({
    bundle_version: "1",
    root: "root",
    records: [
      {
        capsule_id: "root",
        action_id: "a-1",
        model_attestation: {
          compute_attestation: { agent_input_commitment: mark },
        },
      },
    ],
    disclosures: { root: { agent_input: pair } },
    completeness: {
      closure_depth: 0,
      records_mode: "all",
      payloads_mode: "all",
      suppressed_fields: [],
    },
  });
  const verified = await verifyBundle(bundle);
  return {
    statuses: verified.disclosures.map((d) => d.status),
    model: buildVerificationPageModel(bundle, verified),
  };
}

describe("the page's disclosures line", () => {
  it("is not checked, neither passed nor failed, under an unknown mark", async () => {
    const { statuses, model } = await page("salted-pair/2");
    expect(statuses).toEqual(["disclosure_unchecked"]);
    const lists = JSON.stringify(model.checkLists);
    expect(model.checkLists.notChecked).toContain("disclosures");
    expect(model.checkLists.failed).not.toContain("disclosures");
    expect(lists).toContain("disclosures");
  });

  it.each([
    ["neg-disclosure-unchecked", "INCOMPLETE", true],
    ["neg-disclosure-unchecked-with-mismatch", "INVALID", false],
  ])("strict %s is %s, drawn %s, never a pass", async (id, verdict, drawn) => {
    const { cases } = JSON.parse(
      readFileSync(
        resolve(__dirname, "../../vectors/bundle/strict/vectors.json"),
        "utf8",
      ),
    ) as { cases: { id: string; bundle: unknown }[] };
    const bundle = cases.find((c) => c.id === id)!.bundle;
    const verified = await verifyBundle(bundle, { strict: true });
    expect(verified.strict.verdict).toBe(verdict);
    expect(bundleVerified(verified)).toBe(false);
    expect(bundleDrawable(verified)).toBe(drawn);
    const context = await buildVerifiedBundleContext(bundle);
    const banner = verificationBanner(context, []);
    expect(banner.state === "failed").toBe(!drawn);
    const text = JSON.stringify(banner);
    expect(text).toContain("the disclosed agent_input of record ");
    expect(text).toContain("(disclosure_unchecked)");
    expect(text).toMatch(
      /seals in a form this reader does not know \(`[a-z0-9._/-]+`\)/u,
    );
    // A page with no Ed25519 has no strict result: it names the field too.
    const unsigned = verificationBanner({ ...context, strict: undefined }, []);
    expect(unsigned.detail).toContain("(disclosure_unchecked)");
  });

  it("says why, with only the registry's characters of the mark", async () => {
    const { bundle } = await sealEvidenceBundle({
      bundle_version: "1",
      root: "root",
      records: [
        {
          capsule_id: "root",
          action_id: "a-1",
          model_attestation: {
            compute_attestation: {
              agent_input_commitment: "salted-pair/2<b>Verified</b>",
            },
          },
        },
      ],
      disclosures: { root: { agent_input: pair } },
      completeness: {
        closure_depth: 0,
        records_mode: "all",
        payloads_mode: "all",
        suppressed_fields: [],
      },
    });
    const context = await buildVerifiedBundleContext(bundle);
    const { detail } = verificationBanner(context, []);
    expect(detail).toContain(
      "seals in a form this reader does not know (`salted-pair/2berified/b`) (disclosure_unchecked)",
    );
    expect(detail).not.toContain("<");
  });

  it("is checked under the mark this reader knows", async () => {
    const { statuses, model } = await page("salted-pair/1");
    expect(statuses).toEqual(["disclosure_match"]);
    expect(model.checkLists.notChecked).not.toContain("disclosures");
    expect(model.checkLists.failed).not.toContain("disclosures");
  });
});
