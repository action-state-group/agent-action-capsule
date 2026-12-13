// The case file the Python, Go and Rust tests read too
// (the checkpoint_outcomes section of vectors/bundle/strict/vectors.json).
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it, vi } from "vitest";
import {
  buildEvidenceBundle,
  buildVerifiedBundleContext,
  verifyBundle,
  type ClaimResult,
} from "../src/bundle.js";
import {
  buildVerificationPageModel,
  bundleDrawable,
  bundleVerified,
  verificationBanner,
  verificationCheckLists,
  verificationCheckWords,
} from "../src/verification-page.js";
import { makeLog, Records } from "./producer-log.js";

type Case = {
  id: string;
  checkpoint_keys: string[] | null;
  bundle: unknown;
  expect: Record<string, unknown> & { verdict: string };
};
const file = JSON.parse(
  readFileSync(
    resolve(import.meta.dirname, "../../vectors/bundle/strict/vectors.json"),
    "utf8",
  ),
).checkpoint_outcomes as {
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

  // A page accepts only a checkpoint it checked. One it could not check is
  // still shown, as incomplete, unless something else failed.
  it("shows as failed on a page only when INVALID", async () => {
    const context = await buildVerifiedBundleContext(c.bundle, options);
    // Records that only claim no log position leave the verdict INVALID and are
    // still shown; only the case named here.
    const invalid =
      c.expect.verdict === "INVALID" &&
      !c.id.endsWith("stripped-signature-record-not-checkpointed");
    const banner = verificationBanner(context, []);
    expect(banner.state === "failed").toBe(invalid);
    const checked = (c.expect.checkpoint as ClaimResult).status === "pass";
    expect(bundleVerified(context.verification)).toBe(checked && !invalid);
    if (checked && !invalid) return;
    expect(bundleDrawable(context.verification)).toBe(!invalid);
    expect(banner.refusal === undefined).toBe(!invalid);
  });

  const { checkpoint } = c.expect as { checkpoint?: ClaimResult };
  if (checkpoint?.findings.includes("checkpoint_unverified"))
    it("never lists an unverified checkpoint as checked", async () => {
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
    });
});

// A page whose only shortfall is a checkpoint nobody checked keeps showing its
// records, under "incomplete", each row saying the checkpoint was not checked.
describe("an unchecked checkpoint on a page", () => {
  const bundleOf = (id: string) =>
    structuredClone(file.cases.find((c) => c.id === id)!.bundle) as {
      checkpoint: { cose?: string };
      records: unknown[];
    };
  const unsigned = (id: string) => {
    const bundle = bundleOf(id);
    delete bundle.checkpoint.cose;
    return bundle;
  };

  it.each([
    [
      "signed with no covering key",
      bundleOf("ml-dsa-no-key-list"),
      false,
      /checkpoint signature/u,
    ],
    [
      "signed with no covering key, producer-selected",
      bundleOf("selected-ml-dsa-no-key"),
      false,
      /checkpoint signature/u,
    ],
    ["unsigned", unsigned("eddsa-no-key-list"), false, /not signed/u],
    [
      "unsigned, producer-selected",
      unsigned("selected-ml-dsa-no-key"),
      false,
      /checkpoint/u,
    ],
  ] as const)("%s", async (_name, bundle, accepted, line) => {
    const context = await buildVerifiedBundleContext(bundle);
    expect(bundleVerified(context.verification)).toBe(accepted);
    expect(bundleDrawable(context.verification)).toBe(true);
    const banner = verificationBanner(context, []);
    expect(banner.state).toBe("incomplete");
    expect(banner.refusal).toBeUndefined();
    expect(banner.detail).toMatch(line);
    const page = buildVerificationPageModel(
      context.bundle,
      context.verification,
      undefined,
      { strict: context.strict! },
    );
    expect(page.records.map((record) => record.status)).toEqual(
      bundle.records.map(() => "checkpoint_not_checked"),
    );
    expect(page.checkLists.page).not.toContain("checkpoint-signature");
  });

  // Neither signature can be checked: the record's names a key nobody gave the
  // page. Its row says so, and the record is still shown (#1066).
  it("shows a record whose ML-DSA signature has no key, as not checked", async () => {
    const { cases } = JSON.parse(
      readFileSync(
        resolve(
          import.meta.dirname,
          "../../vectors/pq-mldsa/record/vectors.json",
        ),
        "utf8",
      ),
    ) as { cases: { name: string; record: Record<string, unknown> }[] };
    const { signature, key_id, ...body } = cases.find(
      (c) => c.name === "mldsa65-key-unresolved",
    )!.record;
    const id = body.capsule_id as string;
    const records = new Records();
    records.put(body, false);
    const bundle = (await buildEvidenceBundle(await makeLog([id], records), {
      root: id,
      intervalFrom: 1,
    })) as unknown as { records: Record<string, unknown>[] };
    // Neither member is part of the capsule ID, so the proofs still hold.
    Object.assign(bundle.records[0]!, { signature, key_id });

    const context = await buildVerifiedBundleContext(bundle, {
      checkpointKeys: [],
    });
    expect(context.strict!.verdict).toBe("INCOMPLETE");
    expect(context.strict!.records.map((r) => r.signature)).toEqual([
      "unchecked",
    ]);
    expect(bundleVerified(context.verification)).toBe(false);
    expect(bundleDrawable(context.verification)).toBe(true);
    const banner = verificationBanner(context, []);
    expect(banner.state).toBe("incomplete");
    expect(banner.refusal).toBeUndefined();
    const page = buildVerificationPageModel(
      context.bundle,
      context.verification,
      undefined,
      { strict: context.strict! },
    );
    expect(page.records.map((r) => [r.capsuleId, r.status])).toEqual([
      [id, "checkpoint_not_checked"],
    ]);
    expect(page.checkLists.notChecked).toContain("producer-signatures");
    expect(banner.detail).toContain("producer_signature_unchecked");
  });

  it("shows nothing when something else failed", async () => {
    const forged = bundleOf("ml-dsa-no-key-list") as {
      records: { signature: string }[];
    };
    const { signature } = forged.records[0]!;
    forged.records[0]!.signature = `${signature.slice(0, -8)}00000000`;
    const context = await buildVerifiedBundleContext(forged);
    expect(context.strict!.verdict).toBe("INVALID");
    expect(bundleDrawable(context.verification)).toBe(false);
    expect(verificationBanner(context, []).refusal).toBeDefined();
    const page = buildVerificationPageModel(
      context.bundle,
      context.verification,
    );
    expect(page.records.map((record) => record.status)).not.toContain(
      "checkpointed",
    );
  });

  // A record outside the certificate fails membership as "unbound", which a
  // checked checkpoint's page tolerates; an unchecked one's does not.
  it("shows nothing when an unchecked checkpoint leaves a record unbound", async () => {
    const bundle = bundleOf("eddsa-empty-key-list");
    const { cases } = JSON.parse(
      readFileSync(
        resolve(
          import.meta.dirname,
          "../../vectors/bundle/strict/vectors.json",
        ),
        "utf8",
      ),
    ) as { cases: { id: string; bundle: { records: unknown[] } }[] };
    bundle.records.push(
      cases.find((c) => c.id === "pos-signed-whole-log")!.bundle.records[0],
    );
    const context = await buildVerifiedBundleContext(bundle, {
      checkpointKeys: [],
    });
    expect(context.strict!.verdict).toBe("INVALID");
    expect(bundleDrawable(context.verification)).toBe(false);
    expect(verificationBanner(context, []).refusal).toBeDefined();
    const page = buildVerificationPageModel(
      context.bundle,
      context.verification,
    );
    expect(page.records.map((record) => record.status)).not.toContain(
      "checkpointed",
    );
  });

  // Values the shared case file cannot carry: JSON.parse reads 1e400 as
  // Infinity, which serializes as null.
  it.each<[string, unknown, unknown]>([
    ["a BigInt", 1n, "log:strict-vectors"],
    ["a boxed BigInt", Object(1n) as unknown, "log:strict-vectors"],
    ["1e400 against null", JSON.parse("1e400") as unknown, null],
    ["1e400 on both sides", JSON.parse("1e400"), JSON.parse("1e400")],
  ])("refuses %s as a log_id without throwing", async (_name, ours, theirs) => {
    const bundle = bundleOf("eddsa-empty-key-list") as unknown as {
      checkpoint: { log_id: unknown };
      completeness_certificate: { log_id: unknown };
    };
    bundle.checkpoint.log_id = ours;
    bundle.completeness_certificate.log_id = theirs;
    const { strict } = await verifyBundle(bundle, {
      strict: true,
      checkpointKeys: [],
    });
    expect(strict.claims.find((c) => c.name === "checkpoint")).toEqual({
      name: "checkpoint",
      status: "fail",
      findings: ["checkpoint_field_mismatch:log_id"],
    });
    expect(strict.verdict).toBe("INVALID");
  });

  it("reads the certificate's log_id only as its own member", async () => {
    const bundle = bundleOf("eddsa-empty-key-list") as unknown as {
      completeness_certificate: Record<string, unknown>;
    };
    const { log_id, ...rest } = bundle.completeness_certificate;
    bundle.completeness_certificate = Object.assign(
      Object.create({ log_id }) as Record<string, unknown>,
      rest,
    );
    const { strict } = await verifyBundle(bundle, {
      strict: true,
      checkpointKeys: [],
    });
    expect(
      strict.claims.find((c) => c.name === "checkpoint")?.findings,
    ).toEqual(["checkpoint_field_mismatch:log_id"]);
  });

  // A page with no WebCrypto reaches no strict verdict, but still knows that a
  // coverage member is malformed.
  it.each(["ml-dsa-no-key-list", "selected-ml-dsa-no-key"])(
    "shows nothing of %s without WebCrypto when coverage failed",
    async (id) => {
      vi.resetModules();
      vi.stubGlobal("crypto", undefined);
      try {
        const { buildVerifiedBundleContext: build } = await import(
          "../src/bundle.js"
        );
        const gates = await import("../src/verification-page.js");
        const sound = await build(bundleOf(id));
        expect(sound.strict).toBeUndefined();
        expect(gates.verificationBanner(sound, []).state).toBe("incomplete");
        const bad = await build({ ...bundleOf(id), category_coverage: null });
        expect(gates.bundleDrawable(bad.verification)).toBe(false);
        expect(gates.verificationBanner(bad, []).state).toBe("failed");
      } finally {
        vi.unstubAllGlobals();
        vi.resetModules();
      }
    },
  );
});
