import { describe, expect, it } from "vitest";

import { verifyBundle } from "../src/bundle.js";
import { buildVerificationPageModel } from "../src/verification-page.js";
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

  it("is checked under the mark this reader knows", async () => {
    const { statuses, model } = await page("salted-pair/1");
    expect(statuses).toEqual(["disclosure_match"]);
    expect(model.checkLists.notChecked).not.toContain("disclosures");
    expect(model.checkLists.failed).not.toContain("disclosures");
  });
});
