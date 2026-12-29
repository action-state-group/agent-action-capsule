import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { buildVerifiedBundleContext } from "../src/bundle.js";
import {
  UNCHECKED_BUNDLE_REFUSAL,
  UNVERIFIED_BUNDLE_REFUSAL,
  VERIFICATION_BANNER_LINES as LINES,
  verificationBanner,
  type VerificationBanner,
} from "../src/verification-page.js";
import { pageModel } from "./helpers/page-model.js";
import { sealEvidenceBundle, TEST_KEYS } from "./helpers/sealed-bundle.js";

// verificationBanner is the banner's state, line, verdict and details line
// computed from the verification result alone, so a viewer draws AAC's
// verdict without computing one (contract section 6.2). These cases are the
// model's own; each also checks that the banner read with the
// countersignature classification a page draws says exactly the same.

type Obj = Record<string, unknown>;

const SOURCE = (keyId?: string): Obj => ({
  root: "deal",
  records: [
    { capsule_id: "act", ...(keyId ? { key_id: keyId } : {}) },
    {
      capsule_id: "deal",
      ...(keyId ? { key_id: keyId } : {}),
      chain: { parent_capsule_id: "act", relation: "derived_from" },
    },
  ],
  disclosures: {
    act: { agent_output: { step: "act", amount: 1 } },
    deal: { agent_input: { spec_version: "x-example-deal/v0", step: "open" } },
  },
});

function tamperPayload(bundle: Obj): Obj {
  const disclosures = structuredClone(bundle.disclosures) as Record<
    string,
    Record<string, Obj>
  >;
  const entry = Object.values(disclosures).find(
    (value) => value.agent_output !== undefined,
  )!;
  entry.agent_output!.amount = 2;
  return { ...bundle, disclosures };
}

async function model(bundle: unknown): Promise<VerificationBanner> {
  return verificationBanner(await buildVerifiedBundleContext(bundle), []);
}

// The banner a page draws: with the countersignature stamps it classifies.
async function drawn(bundle: unknown): Promise<VerificationBanner> {
  return (await pageModel(bundle)).banner;
}

describe("verificationBanner", () => {
  it("a fully signed bundle with no witness receipt: incomplete, valid, naming the missing witness", async () => {
    const { bundle } = await sealEvidenceBundle(SOURCE(TEST_KEYS.a), {
      signCheckpoint: true,
    });
    const banner = await model(bundle);
    expect(banner).toEqual({
      state: "incomplete",
      line: LINES.noWitness,
      verdict: "valid",
      checkpoint: "verified",
      detail:
        "No witness receipt covers this log's checkpoint, so only its producer vouches for it.",
      uncheckpointed: 0,
    });
    expect(banner.line).not.toBe(LINES.verified);
    expect(await drawn(bundle)).toEqual(banner);
  });

  it("an unsigned checkpoint: incomplete, and no not-checked list to point at", async () => {
    const { bundle } = await sealEvidenceBundle(SOURCE(TEST_KEYS.a));
    const banner = await model(bundle);
    expect(banner.state).toBe("incomplete");
    expect(banner.line).toBe(LINES.incompleteNoList);
    expect(banner.checkpoint).toBe("absent");
    expect(banner.detail).toBe(
      "This page did not check " +
        "the checkpoint signature, because the checkpoint is not signed (checkpoint_signature_absent). " +
        "Interval coverage and per-record membership are checkpoint_unverified: " +
        "relative to a producer-asserted checkpoint that is not signed. " +
        "No witness receipt covers this log's checkpoint, so only its producer vouches for it.",
    );
    expect(banner.refusal).toBeUndefined();
    expect(await drawn(bundle)).toEqual(banner);
  });

  it("a countersignature it cannot check: the incomplete line points at the not-checked list", async () => {
    const { bundle } = await sealEvidenceBundle(SOURCE(TEST_KEYS.a));
    const countersigned = {
      ...bundle,
      countersignatures: [{ type: "countersign/v2", anything: true }],
    };
    const context = await buildVerifiedBundleContext(countersigned);
    const without = verificationBanner(context, []);
    const banner = verificationBanner(context, [
      { kind: "unverified", type: "countersign/v2", reason: "type" },
    ]);
    // Only the line changes: the stamp adds a not-checked list for the
    // banner to point at, and never changes the state or the verdict.
    expect(without.line).toBe(LINES.incompleteNoList);
    expect(banner).toEqual({ ...without, line: LINES.incomplete });
    expect(await drawn(countersigned)).toEqual(banner);
  });

  it("a producer signature under the wrong key: refused, naming it", async () => {
    const { bundle } = await sealEvidenceBundle(SOURCE(TEST_KEYS.a), {
      signCheckpoint: true,
      signWith: { act: "b" },
    });
    const banner = await model(bundle);
    expect(banner.state).toBe("failed");
    expect(banner.line).toBe(LINES.refused);
    expect(banner.verdict).toBe("invalid");
    expect(banner.detail).toBe(
      "What failed: 1 of 2 records' producer signatures do not verify (producer_signature_invalid).",
    );
    expect(banner.refusal).toBe(UNVERIFIED_BUNDLE_REFUSAL);
    expect(await drawn(bundle)).toEqual(banner);
  });

  it("a record not yet checkpointed: incomplete, counted, the records shown", async () => {
    const { bundle } = await sealEvidenceBundle(SOURCE(TEST_KEYS.a), {
      signCheckpoint: true,
      uncheckpointed: ["act"],
    });
    const banner = await model(bundle);
    expect(banner).toEqual({
      state: "incomplete",
      line: LINES.incomplete,
      verdict: "incomplete",
      checkpoint: "verified",
      detail:
        "1 of 2 records is sealed, not yet checkpointed (bound to no log position). No witness receipt covers this log's checkpoint, so only its producer vouches for it.",
      uncheckpointed: 1,
    });
    expect(await drawn(bundle)).toEqual(banner);
  });

  it("a tampered payload: refused, with the refusal line naming what failed", async () => {
    const { bundle } = await sealEvidenceBundle(SOURCE(TEST_KEYS.a), {
      signCheckpoint: true,
    });
    const tampered = tamperPayload(bundle);
    const banner = await model(tampered);
    expect(banner).toEqual({
      state: "failed",
      line: LINES.refused,
      verdict: "invalid",
      checkpoint: "verified",
      detail: "What failed: the disclosed values (disclosure_mismatch).",
      uncheckpointed: 0,
      refusal: UNVERIFIED_BUNDLE_REFUSAL,
    });
    expect(await drawn(tampered)).toEqual(banner);
  });

  // The words of a refused page (#1249): the box calls it a file, and the line
  // under it says only what the box does not.
  it("the refused and unchecked words", () => {
    expect(LINES.refused).toBe("✗ This file did not verify: do not rely on it");
    expect(UNVERIFIED_BUNDLE_REFUSAL).toBe(
      "Its records are not shown. How this page was checked, below, lists which checks failed.",
    );
    expect(UNCHECKED_BUNDLE_REFUSAL).toBe(
      "This page cannot check this file here. Its records, rows and payloads are not shown.",
    );
  });
});

// A witness receipt carried in the checkpoint (vectors/bundle/strict) decides
// whether a valid verdict is drawn as verified (contract section 6.2).
describe("verificationBanner: direct witness receipts", () => {
  const strictVectors = JSON.parse(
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
  ) as {
    witness_directory: unknown;
    cases: { id: string; bundle: Obj }[];
  };
  const banner = async (id: string, directory: boolean) =>
    verificationBanner(
      await buildVerifiedBundleContext(
        strictVectors.cases.find((c) => c.id === id)!.bundle,
        directory ? { witnessDirectory: strictVectors.witness_directory } : {},
      ),
      [],
    );

  it("a receipt that verifies here: verified", async () => {
    expect(await banner("pos-witness-cll", true)).toMatchObject({
      state: "verified",
      verdict: "valid",
      line: LINES.verified,
      detail: "",
    });
  });

  it("a receipt this page cannot check: incomplete, never witnessed", async () => {
    expect(await banner("pos-witness-cll-no-directory", false)).toMatchObject({
      state: "incomplete",
      verdict: "valid",
      line: LINES.witnessUnchecked,
    });
  });

  it("a stub receipt never reached a witness: no witness", async () => {
    expect(await banner("pos-witness-stub", true)).toMatchObject({
      state: "incomplete",
      verdict: "valid",
      line: LINES.noWitness,
    });
  });

  it("a receipt that fails: failed, whatever else passed", async () => {
    expect(await banner("neg-witness-cll-wrong-key", true)).toMatchObject({
      state: "failed",
      verdict: "invalid",
    });
  });

  it("a top-level receipts entry that is no receipt carries none", async () => {
    const { bundle } = await sealEvidenceBundle(SOURCE(TEST_KEYS.a), {
      signCheckpoint: true,
    });
    const b = await model({ ...bundle, receipts: [{ note: "x" }] });
    expect(b).toMatchObject({ state: "incomplete", line: LINES.noWitness });
  });

  it("a top-level receipts entry in the page's format is a receipt carried, not checked here", async () => {
    const { bundle } = await sealEvidenceBundle(SOURCE(TEST_KEYS.a), {
      signCheckpoint: true,
    });
    const b = await model({
      ...bundle,
      receipts: [{ witness: "w", time: "t", grade: "mmr-verified" }],
    });
    expect(b).toMatchObject({
      state: "incomplete",
      line: LINES.witnessUnchecked,
    });
  });
});

describe("VERIFICATION_BANNER_LINES.witnessCheckedByVerifier", () => {
  it("is the fixed wording a host shows when the owner's verifier checked the witness", () => {
    expect(LINES.witnessCheckedByVerifier).toBe(
      "A witness vouched for this log; your verifier checked it, not this page",
    );
  });
});
