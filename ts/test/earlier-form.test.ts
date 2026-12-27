import { describe, expect, it } from "vitest";
import { verifyBundle } from "../src/bundle.js";
import { batchCases, type Obj } from "./helpers/verifier-batch.js";

// The shared cases for a checkpoint in the draft -01 claims form: it still
// passes, and what rests on it is labelled.

interface Claim {
  status: string;
  findings: readonly string[];
}

const cases = (
  batchCases() as unknown as {
    earlier_form_checkpoint: {
      range: { id: string; bundle: Obj; expect: Record<string, Claim> }[];
      history: {
        id: string;
        bundle: Obj;
        expect: {
          status: string;
          anchor_checkpoint: string[];
          joins: [string, string[]][];
        };
      }[];
    };
  }
).earlier_form_checkpoint;

const claim = ({ status, findings }: Claim): Claim => ({
  status,
  findings: [...findings],
});

describe("a checkpoint in the draft -01 form", () => {
  it.each(cases.range)("$id still passes and is labelled", async (c) => {
    const plain = await verifyBundle(c.bundle);
    const { strict, ...strictResult } = await verifyBundle(c.bundle, {
      strict: true,
    });
    expect(claim(plain.intervalCoverage)).toEqual(c.expect.interval_coverage);
    expect(claim(plain.perRecordMembership)).toEqual(
      c.expect.per_record_membership,
    );
    expect(claim(strictResult.perRecordMembership)).toEqual(
      c.expect.per_record_membership,
    );
    const checkpoint = strict.claims.find((n) => n.name === "checkpoint")!;
    expect(claim(checkpoint)).toEqual(c.expect.strict_checkpoint);
    expect(strict.verdict).not.toBe("INVALID");
  });

  it.each(cases.history)("$id keeps the join view", async (c) => {
    const result = await verifyBundle(c.bundle);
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
