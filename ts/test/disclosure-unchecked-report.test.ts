import { describe, expect, it } from "vitest";

import { verifyBundle, buildVerifiedBundleContext } from "../src/bundle.js";
import { reportState } from "../src/outcome-report.js";
import { sealEvidenceBundle } from "./helpers/sealed-bundle.js";

describe("an unknown commitment mark in the views", () => {
  it("counts a cited report as unchecked, never unreadable or withheld", () => {
    const digest = "a".repeat(64);
    const records = new Map([
      [digest, { agentInput: { state: "disclosure_unchecked" } }],
    ]);
    const claim = { evidence: [{ digest }] };
    expect(reportState(records as never, claim as never)).toBe("unchecked");
  });

  it("keeps a member with no committed digest a mismatch", async () => {
    const { bundle, ids } = await sealEvidenceBundle({
      bundle_version: "1",
      root: "root",
      records: [
        {
          capsule_id: "root",
          action_id: "a-1",
          model_attestation: {
            compute_attestation: { agent_output_commitment: "other/1" },
          },
        },
      ],
      completeness: {
        closure_depth: 0,
        records_mode: "all",
        payloads_mode: "all",
        suppressed_fields: [],
      },
    });
    const id = ids.root!;
    bundle.disclosures = { [id]: { agent_output: "x" } };
    const verified = await verifyBundle(bundle);
    expect(verified.disclosures.map((d) => d.status)).toEqual([
      "disclosure_no_committed_digest",
    ]);
    const context = await buildVerifiedBundleContext(bundle);
    expect(context.resolvedDisclosures.get(id)?.agent_output.state).toBe(
      "disclosure_mismatch",
    );
  });
});
