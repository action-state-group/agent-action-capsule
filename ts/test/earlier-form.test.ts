import { describe, expect, it } from "vitest";
import {
  buildVerifiedBundleContext,
  verifyBundle,
  type VerifyBundleOptions,
} from "../src/bundle.js";
import {
  bundleDrawable,
  verificationBanner,
  verificationCheckLists,
} from "../src/verification-page.js";
import { batchCases, type Obj } from "./helpers/verifier-batch.js";

// The shared cases for a checkpoint in the draft -01 claims form: it still
// passes, and what rests on it is labelled.

interface Claim {
  status: string;
  findings: readonly string[];
}

interface Case {
  id: string;
  kind: "range" | "empty" | "parent" | "composed";
  bundle: Obj;
  controller_bindings?: Obj[];
  binding_revocations?: Obj[];
  expect: Record<string, unknown>;
}

const cases = (batchCases() as unknown as { earlier_form_checkpoint: Case[] })
  .earlier_form_checkpoint;

const of = (kind: Case["kind"]): Case[] => cases.filter((c) => c.kind === kind);

const claim = ({ status, findings }: Claim): Claim => ({
  status,
  findings: [...findings],
});

async function strictOf(bundle: Obj) {
  return (await verifyBundle(bundle, { strict: true })).strict;
}

const named = (
  strict: Awaited<ReturnType<typeof strictOf>>,
  name: string,
): Claim => claim(strict.claims.find((n) => n.name === name)!);

// A released cll has no named read of that form: it reads it as current, so
// nothing is labelled.
const namedRead =
  "earlierFormCheckpointMetadata" in (await import("@action-state-group/cll"));

describe.skipIf(!namedRead)("a checkpoint in the draft -01 form", () => {
  // Exactly the verdict of the current-form twin, which the shared case pins.
  it.each(cases)("$id gives its current-form verdict", async (c) => {
    expect((await strictOf(c.bundle)).verdict).toBe(c.expect.verdict);
  });

  it.each(of("range"))("$id still passes and is labelled", async (c) => {
    const plain = await verifyBundle(c.bundle);
    const strict = await strictOf(c.bundle);
    expect(claim(plain.intervalCoverage)).toEqual(c.expect.interval_coverage);
    expect(claim(plain.perRecordMembership)).toEqual(
      c.expect.per_record_membership,
    );
    expect(named(strict, "checkpoint")).toEqual(c.expect.strict_checkpoint);
    expect(claim(strict.witnesses!)).toEqual(c.expect.strict_witnesses);
  });

  it.each(of("range"))("$id is never shown as verified", async (c) => {
    const context = await buildVerifiedBundleContext(c.bundle);
    const banner = verificationBanner(context, []);
    expect(banner.checkpoint).toBe("earlier-form");
    expect(banner.detail).toContain("earlier form of draft -01");
  });

  // The page rulings on #1198: the banner as a whole does not turn to failed,
  // and "earlier-form" never takes the look of a failed check.
  it.each(of("range"))("$id does not turn the banner to failed", async (c) => {
    const banner = verificationBanner(
      await buildVerifiedBundleContext(c.bundle),
      [],
    );
    expect(banner.state).toBe("incomplete");
    expect(banner.verdict).not.toBe("invalid");
    expect(banner.refusal).toBeUndefined();
  });

  it.each(of("range"))("$id is not drawn as a failed check", async (c) => {
    const context = await buildVerifiedBundleContext(c.bundle);
    expect(verificationBanner(context, []).checkpoint).not.toBe("invalid");
    const lists = verificationCheckLists(c.bundle, context.verification);
    expect(lists.failed).toEqual([]);
    expect(lists.page).toContain("checkpoint-signature");
  });

  it.each(of("empty"))("$id labels the empty history", async (c) => {
    const plain = await verifyBundle(c.bundle);
    expect(plain.historyCheckpoint?.findings).toContain(
      "checkpoint_earlier_form",
    );
    expect(named(await strictOf(c.bundle), "checkpoint")).toEqual(
      c.expect.strict_checkpoint,
    );
    const banner = verificationBanner(
      await buildVerifiedBundleContext(c.bundle),
      [],
    );
    expect(banner.checkpoint).toBe("earlier-form");
    expect(banner.detail).toContain("earlier form of draft -01");
    expect(
      bundleDrawable((await buildVerifiedBundleContext(c.bundle)).verification),
    ).toBe(true);
  });

  it.each(of("parent"))("$id labels the witness alone", async (c) => {
    const strict = await strictOf(c.bundle);
    expect(named(strict, "checkpoint")).toEqual(c.expect.strict_checkpoint);
    expect(claim(strict.parentWitness!)).toEqual(c.expect.parent_witness);
  });

  it.each(of("composed"))("$id labels the joins", async (c) => {
    const options = {
      controllerBindings: c.controller_bindings,
      bindingRevocations: c.binding_revocations,
    } as VerifyBundleOptions;
    const result = await verifyBundle(c.bundle, options);
    const composed = result.extensions.find(
      (e) => e.kind === "composed/v1",
    )!.composed!;
    expect(composed.status).toBe(c.expect.status);
    if (composed.malformed) throw new Error("malformed block");
    expect(
      composed.members.flatMap((m) =>
        m.history === undefined ? [] : [m.history.anchorCheckpoint],
      ),
    ).toEqual(c.expect.anchor_checkpoint);
    expect(composed.joins.map((j) => [j.result, j.findings ?? []])).toEqual(
      c.expect.joins,
    );
  });
});
