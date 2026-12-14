import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { buildVerifiedBundleContext, verifyBundle } from "../src/bundle.js";
import { decodeStrictJson, type ParsedJson } from "../src/json.js";
import {
  bundleDrawable,
  bundleVerified,
  buildVerificationPageModel,
  UNVERIFIED_BUNDLE_REFUSAL,
  VERIFICATION_BANNER_LINES,
  verificationBanner,
  verificationCheckLists,
} from "../src/verification-page.js";
import { verifyClass1, verifyStore } from "../src/verify.js";
import { pageModel } from "./helpers/page-model.js";
import {
  batchCases,
  brokenCheckpoint,
  emptyHistory,
  failingEmptyHistories,
  signedEmptyHistory,
  unsignedCheckpoint,
  vectorBundle,
  type Obj,
} from "./helpers/verifier-batch.js";

async function page(bundle: unknown) {
  const context = await buildVerifiedBundleContext(bundle);
  const strict = context.strict!;
  return {
    context,
    banner: verificationBanner(context, []),
    model: buildVerificationPageModel(
      context.bundle,
      context.verification,
      undefined,
      { strict },
    ),
  };
}

describe("an empty history in the strict reading (#925), shared cases", () => {
  it.each(batchCases().empty_history_strict.map((c) => [c.id, c] as const))(
    "%s",
    async (_id, c) => {
      const result = await verifyBundle(c.bundle, {
        strict: true,
        requireSignature: c.require_signature,
      });
      expect(result.strict.verdict).toBe(c.expect.verdict);
      if (c.expect.plain_graph_closure_findings !== undefined) {
        expect(result.graphClosure.status).toBe("fail");
        expect(result.graphClosure.findings).toEqual(
          c.expect.plain_graph_closure_findings,
        );
        expect(result.history).toBeUndefined();
      }
      if (c.expect.history_state === null) {
        expect(result.history).toBeUndefined();
        expect(result.strict.refusals).not.toEqual([]);
        return;
      }
      expect(result.history).toEqual({
        state: c.expect.history_state,
        since: c.expect.since,
      });
      expect(result.strict.refusals).toEqual([]);
      // Every claim, so none gains a finding: the shared file lists all but
      // the checkpoint claim, which is that of an absent checkpoint.
      expect(
        Object.fromEntries(
          result.strict.claims.map(({ name, status, findings }) => [
            name,
            { status, findings },
          ]),
        ),
      ).toEqual({
        ...c.expect.claims,
        checkpoint: {
          status: "withheld",
          findings: ["checkpoint_signature_absent"],
        },
      });
      expect(bundleVerified(result)).toBe(false);
      expect(bundleDrawable(result)).toBe(true);
    },
  );
});

describe("an empty history on a page (#925)", () => {
  // #960: a checkpoint that is no object has no signature to call failed.
  it.each(
    batchCases()
      .empty_history_strict.filter((c) =>
        /^empty-records-with-(string|null|array)-checkpoint$/.test(c.id),
      )
      .map((c) => [c.id, c] as const),
  )("%s: refused, with no signature check listed as failed", async (_id, c) => {
    const { banner, model } = await page(c.bundle);
    expect(banner.verdict).toBe("invalid");
    expect(model.checkLists.failed).not.toContain("checkpoint-signature");
    expect(model.checkLists.page).not.toContain("checkpoint-signature");
  });

  it("unsigned: no history, with no date, not failed", async () => {
    const { context, banner, model } = await page(emptyHistory());
    expect(bundleDrawable(context.verification)).toBe(true);
    expect(bundleVerified(context.verification)).toBe(false);
    expect(banner).toEqual({
      state: "incomplete",
      line: "No history: this log holds no records",
      verdict: "incomplete",
      checkpoint: "absent",
      detail: "This Bundle carries no signed checkpoint, so no date is given.",
      uncheckpointed: 0,
    });
    expect(model.checkLists.failed).toEqual([]);
    expect(model.checkLists.notChecked).toEqual([]);
    const results = model.checks.map((c) => c.result);
    expect(results).toContain("no history to check here");
    expect(results).not.toContain("not checked no evidence supplied");
    expect(results).not.toContain("still withheld pending producer disclosure");
  });

  it("validly signed: no history since the signed time", async () => {
    const bundle = signedEmptyHistory();
    const since = (bundle.checkpoint as Obj).timestamp as string;
    const strict = await verifyBundle(bundle, { strict: true });
    expect(strict.strict.verdict).toBe("INCOMPLETE");
    expect(strict.history).toEqual({ state: "none", since });
    const { banner, model } = await page(bundle);
    expect(banner.line).toBe(VERIFICATION_BANNER_LINES.noHistory);
    expect(banner.checkpoint).toBe("verified");
    expect(banner.refusal).toBeUndefined();
    expect(banner.detail).toBe(
      `No history as of ${since}, the time its signed checkpoint states. No witness receipt covers this log's checkpoint, so only its producer vouches for it.`,
    );
    expect(model.checkLists.page).toContain("checkpoint-signature");
  });

  it("a broken checkpoint signature is refused", async () => {
    const bundle = brokenCheckpoint(signedEmptyHistory());
    const { context, banner, model } = await page(bundle);
    expect(context.strict?.verdict).toBe("INVALID");
    expect(context.verification.history?.since).toBeNull();
    expect(bundleDrawable(context.verification)).toBe(false);
    expect(banner.state).toBe("failed");
    expect(banner.refusal).toBe(UNVERIFIED_BUNDLE_REFUSAL);
    expect(model.checkLists.failed).toContain("checkpoint-signature");
    // A plain result, with no strict refusals to read, refuses it too.
    expect(bundleDrawable(await verifyBundle(bundle))).toBe(false);
  });

  it("a signed checkpoint no key covers: no date, not failed", async () => {
    const context = await buildVerifiedBundleContext(signedEmptyHistory(), {
      checkpointKeys: [],
    });
    const banner = verificationBanner(context, []);
    expect(banner.line).toBe(VERIFICATION_BANNER_LINES.noHistory);
    expect(banner.checkpoint).toBe("unverified");
    expect(banner.detail).toBe(
      "This page could not check its checkpoint signature, so no date is given.",
    );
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

  it("zero records beside a root is still refused", async () => {
    const { context, banner } = await page({
      ...emptyHistory(),
      root: "0".repeat(64),
    });
    expect(bundleDrawable(context.verification)).toBe(false);
    expect(banner.state).toBe("failed");
  });
});

describe("a repeated seq is given in records order (#399), shared cases", () => {
  it.each(batchCases().repeated_seq.map((c) => [c.id, c] as const))(
    "%s",
    async (_id, c) => {
      const plain = await verifyBundle(c.bundle);
      expect(plain.perRecordMembership).toEqual(c.expect_per_record_membership);
      const strict = await verifyBundle(c.bundle, { strict: true });
      expect(strict.strict.verdict).toBe("INVALID");
    },
  );
});

describe("a refused producer selection (#917)", () => {
  it("a deleted record signature does not list a membership that holds as failed", async () => {
    const bundle = vectorBundle("strict", "incomplete-producer-selected");
    delete (bundle.records as Obj[])[0]!.signature;
    const { context, banner, model } = await page(bundle);
    expect(context.strict?.refusals).toEqual(["signatures"]);
    expect(bundleVerified(context.verification)).toBe(false);
    expect(bundleDrawable(context.verification)).toBe(false);
    expect(banner.state).toBe("failed");
    expect(model.checkLists.failed).toEqual(["producer-signatures"]);
    expect(
      verificationCheckLists(context.bundle, context.verification).failed,
    ).toEqual([]);
  });

  it("a broken proof is still listed as failed", async () => {
    const { context, model } = await page(
      vectorBundle("strict", "neg-producer-selected-proof-invalid"),
    );
    expect(bundleDrawable(context.verification)).toBe(false);
    expect(model.checkLists.failed).toContain("membership");
  });
});

describe("a producer selection with no signed checkpoint (#367)", () => {
  it("is INCOMPLETE, drawn and not verified", async () => {
    const bundle = unsignedCheckpoint(
      vectorBundle("strict", "incomplete-producer-selected"),
    );
    const strict = await verifyBundle(bundle, { strict: true });
    expect(strict.strict.verdict).toBe("INCOMPLETE");
    const { context, banner } = await page(bundle);
    expect(bundleDrawable(context.verification)).toBe(true);
    expect(bundleVerified(context.verification)).toBe(false);
    expect(banner.state).toBe("incomplete");
  });

  it("with a broken inclusion proof is INVALID and not drawn", async () => {
    const bundle = unsignedCheckpoint(
      vectorBundle("strict", "neg-producer-selected-proof-invalid"),
    );
    const strict = await verifyBundle(bundle, { strict: true });
    expect(strict.strict.verdict).toBe("INVALID");
    const { context, banner } = await page(bundle);
    expect(bundleDrawable(context.verification)).toBe(false);
    expect(banner.state).toBe("failed");
  });
});

interface ChainCase {
  id: string;
  child: ParsedJson;
  store: ParsedJson[];
  expect: string | null;
}
// The chain_parent list of vectors/bundle/verifier-batch/.
const chainCases = () =>
  (
    decodeStrictJson(
      readFileSync(
        resolve(
          import.meta.dirname,
          "..",
          "..",
          "vectors",
          "bundle",
          "verifier-batch",
          "vectors.json",
        ),
      ),
    ) as unknown as { chain_parent: ChainCase[] }
  ).chain_parent;
const CHAIN_ERRORS = ["chain_parent_missing", "chain_parent_invalid"];

describe("check 6 validates the chain parent (#338), shared cases", () => {
  it.each(chainCases().map((c) => [c.id, c] as const))("%s", async (_id, c) => {
    const { findings } = await verifyClass1(c.child, c.store);
    expect(
      findings
        .filter((f) => f.check === 6 && f.severity === "error")
        .map((f) => f.code),
    ).toEqual(c.expect === null ? [] : [c.expect]);
  });

  const byId = (id: string) => chainCases().find((c) => c.id === id)!;

  it("says the parent's content does not match its id", async () => {
    const c = byId("parent-altered");
    const { findings } = await verifyClass1(c.child, c.store);
    expect(
      findings.find((f) => f.code === "chain_parent_invalid")?.detail,
    ).toContain("its content does not match that capsule_id");
  });

  it("accepts a Set of ids as the caller's assertion", async () => {
    const c = byId("parent-altered");
    const parent = (c.child as { chain: { parent_capsule_id: string } }).chain
      .parent_capsule_id;
    const { findings } = await verifyClass1(c.child, new Set([parent]));
    expect(findings.map((f) => f.code)).not.toContain("chain_parent_invalid");
    expect(findings.map((f) => f.code)).not.toContain("chain_parent_missing");
  });

  it("verifyStore: an invalid parent is not closed by a supersedes", async () => {
    const c = byId("parent-altered");
    const ledger = [...c.store, c.child];
    const results = await verifyStore(ledger);
    const codes = results.map((r) =>
      r.findings
        .map((f) => f.code)
        .filter((code) => CHAIN_ERRORS.includes(code)),
    );
    expect(codes.at(-1)).toEqual(["chain_parent_invalid"]);
    expect(results.flatMap((r) => r.findings.map((f) => f.code))).not.toContain(
      "concurrent_supersedes",
    );
    // With the parent intact, the second supersedes is reported.
    const valid = byId("parent-valid");
    expect(
      (await verifyStore([...valid.store, valid.child])).flatMap((r) =>
        r.findings.map((f) => f.code),
      ),
    ).toContain("concurrent_supersedes");
  });
});

describe("an empty history whose checkpoint.cose is null (#925)", () => {
  it("names the checkpoint as invalid, not absent", async () => {
    const refused = batchCases().empty_history_strict.find(
      (c) => c.id === "empty-records-with-null-checkpoint-cose",
    )!;
    const context = await buildVerifiedBundleContext(refused.bundle);
    expect(verificationBanner(context, []).checkpoint).toBe("invalid");
    expect(
      verificationCheckLists(context.bundle, context.verification, {
        stamps: [],
        strict: context.strict!,
      }).failed,
    ).toContain("checkpoint-signature");
  });
});

describe("a present null checkpoint.cose (#950)", () => {
  afterEach(() => {
    vi.doUnmock("@action-state-group/cll");
    vi.resetModules();
  });

  it("fails the strict checkpoint claim as malformed, with or without the checkpoint verifier", async () => {
    const bundle = { ...emptyHistory(), checkpoint: { cose: null } };
    const checkpointClaim = async () => {
      const { verifyBundle: verify } = await import("../src/bundle.js");
      const result = await verify(bundle, { strict: true });
      return result.strict!.claims.find((c) => c.name === "checkpoint");
    };
    const expected = {
      name: "checkpoint",
      status: "fail",
      findings: ["checkpoint_signature_malformed"],
    };
    expect(await checkpointClaim()).toEqual(expected);
    vi.resetModules();
    vi.doMock("@action-state-group/cll", () => {
      throw new Error("Cannot find package '@action-state-group/cll'");
    });
    expect(await checkpointClaim()).toEqual(expected);
  });

  it("reads an explicit undefined, or a null only the prototype carries, as absent", async () => {
    const absent = {
      name: "checkpoint",
      status: "withheld",
      findings: ["checkpoint_signature_absent"],
    };
    const claimOf = async (checkpoint: Obj) => {
      const result = await verifyBundle(
        { ...emptyHistory(), checkpoint },
        { strict: true },
      );
      return result.strict!.claims.find((c) => c.name === "checkpoint");
    };
    expect(await claimOf({ cose: undefined })).toEqual(absent);
    expect(await claimOf(Object.create({ cose: null }))).toEqual(absent);
  });
});
