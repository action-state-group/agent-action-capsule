// The case file the Python, Go and Rust tests read too
// (python/scripts/checkpoint_outcome_cases.py writes it).
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  buildVerifiedBundleContext,
  verifyBundle,
  type ClaimResult,
} from "../src/bundle.js";
import {
  bundleVerified,
  verificationBanner,
  verificationCheckLists,
  verificationCheckWords,
} from "../src/verification-page.js";

type Case = {
  id: string;
  checkpoint_keys: string[] | null;
  bundle: unknown;
  expect: Record<string, unknown> & { verdict: string };
};
const file = JSON.parse(
  readFileSync(
    resolve(
      import.meta.dirname,
      "../../python/tests/testdata/bundle-checkpoint-outcome-cases.json",
    ),
    "utf8",
  ),
) as {
  keys: Record<string, { log_id: string; public_key_hex: string }>;
  cases: Case[];
};
const claim = ({ status, findings }: ClaimResult) => ({ status, findings });

describe.each(file.cases)("$id", (c) => {
  // null is no key list; a list, even an empty one, is the whole trust.
  const options =
    c.checkpoint_keys === null
      ? {}
      : {
          checkpointKeys: c.checkpoint_keys.map((name) => ({
            logId: file.keys[name]!.log_id,
            publicKey: Uint8Array.from(
              Buffer.from(file.keys[name]!.public_key_hex, "hex"),
            ),
          })),
        };

  it("verifies as every implementation does", async () => {
    const { strict } = await verifyBundle(c.bundle, {
      ...options,
      strict: true,
    });
    const named = (name: string) =>
      claim(strict.claims.find((x) => x.name === name)!);
    const got: Record<string, unknown> = {
      verdict: strict.verdict,
      checkpoint: named("checkpoint"),
      interval_coverage: named("interval_coverage"),
      per_record_membership: named("per_record_membership"),
    };
    if (c.expect.plain !== undefined) {
      const plain = await verifyBundle(c.bundle, options);
      got.plain = {
        interval_coverage: claim(plain.intervalCoverage),
        per_record_membership: claim(plain.perRecordMembership),
      };
    }
    if (c.expect.parent_witness !== undefined)
      got.parent_witness = {
        status: strict.parentWitness!.status,
        findings: strict.parentWitness!.findings,
      };
    expect(got).toEqual(c.expect);
  });

  it("shows as failed on a page only when INVALID", async () => {
    const context = await buildVerifiedBundleContext(c.bundle, options);
    const invalid = c.expect.verdict === "INVALID";
    expect(verificationBanner(context, []).state === "failed").toBe(invalid);
    if (!invalid) expect(bundleVerified(context.verification)).toBe(true);
  });

  const { checkpoint } = c.expect as { checkpoint?: ClaimResult };
  it.runIf(checkpoint?.findings.includes("checkpoint_unverified"))(
    "never lists an unverified checkpoint as checked",
    async () => {
      const context = await buildVerifiedBundleContext(c.bundle, options);
      const lists = verificationCheckLists(
        context.bundle,
        context.verification,
        { strict: context.strict! },
      );
      expect(lists.page).not.toContain("checkpoint-signature");
      // A refused page draws no check it did not reach.
      if (c.expect.verdict === "INVALID") return;
      expect(lists.notChecked).toContain("checkpoint-signature");
      // A passed proof says what it rests on.
      if (lists.page.includes("membership") && lists.failed.length === 0)
        expect(
          verificationCheckWords("checkpoint-signature", "notChecked", lists),
        ).toContain("a checkpoint the producer asserted");
    },
  );
});
