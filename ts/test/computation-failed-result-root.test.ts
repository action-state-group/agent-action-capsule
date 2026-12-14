// A WebCrypto call that rejects is not a verdict on a Result root's records:
// the paths below reject with ComputationFailedError, where an input wrong
// without the call still reads as it did before (#968). Each sweep fails every
// SubtleCrypto call of one run in turn and expects a rejection each time; the
// run fails if any catch on the path reads a failed call as a verdict.

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  buildResultRoot,
  carriedCapsuleCommitment,
  resolveCarriedInput,
} from "../src/result-root.js";
import { jsonDigest, sha256Hex } from "../src/json.js";
import { computeCapsuleId } from "../src/verify.js";
import { everyFailureRejects } from "./helpers/failing-subtle.js";
import { sealEvidenceBundle } from "./helpers/sealed-bundle.js";

type Obj = Record<string, unknown>;

afterEach(() => vi.unstubAllGlobals());

describe("buildResultRoot's signer check with a failing WebCrypto", () => {
  const closeBundle = async (): Promise<Obj> =>
    (
      await sealEvidenceBundle(
        JSON.parse(
          readFileSync(
            resolve(
              process.cwd(),
              "test",
              "testdata",
              "result-root-close-bundle.json",
            ),
            "utf8",
          ),
        ) as Obj,
      )
    ).bundle;

  it("rejects whichever call fails, never reads the linking record's key as unverified", async () => {
    const bundle = await closeBundle();
    const swept = await everyFailureRejects(
      () => buildResultRoot(bundle),
      ["digest", "importKey", "verify"],
    );
    expect(swept).toBeGreaterThan(0);
  });

  it("still reads a linking record with no signature as an unverified key, with a working WebCrypto", async () => {
    const { bundle } = await sealEvidenceBundle(
      JSON.parse(
        readFileSync(
          resolve(
            process.cwd(),
            "test",
            "testdata",
            "result-root-close-bundle.json",
          ),
          "utf8",
        ),
      ) as Obj,
      { unsigned: ["close-b"] },
    );
    const close = (await buildResultRoot(bundle)).claims[1]!.close!;
    expect(close.ignored[0]).toMatchObject({ keyVerified: false });
  });
});

describe("a carried capsule with a failing WebCrypto", () => {
  const enc = new TextEncoder();
  const b64url = (bytes: Uint8Array): string =>
    btoa(String.fromCharCode(...bytes))
      .replaceAll("+", "-")
      .replaceAll("/", "_")
      .replace(/=+$/u, "");
  const report = {
    record_type: "evaluation-report/v1",
    period: "day:2026-09-23",
    contract_ref: "airline-support-outcomes@1.4.0",
    judge_pin_digest: "ab".repeat(32),
  };

  async function carried(options?: {
    withOriginal?: boolean;
    tamperCapsule?: boolean;
  }): Promise<{ header: Obj; payloads: Obj; capsuleId: string }> {
    const capsule: Obj = {
      action_id: "urn:test:report",
      action_type: "fyi",
      assurance: {
        attestation_mode: "self_attested",
        effect_mode: "not_applicable",
        ledger_mode: "standalone",
      },
      canonicalization_id: "jcs",
      developer: "test",
      format_version: "4",
      model_attestation: {
        compute_attestation: { agent_input_digest: await jsonDigest(report) },
      },
      operator: "test",
      spec_version: "draft-mih-scitt-agent-action-capsule-05",
      timestamp: "2026-09-23T23:59:59Z",
    };
    capsule.capsule_id = await computeCapsuleId(capsule as never);
    if (options?.tamperCapsule) capsule.operator = "someone-else";
    const parts: Uint8Array<ArrayBuffer>[] = [
      enc.encode(JSON.stringify(capsule)),
      Uint8Array.from([0xd2, 0x84, 0x58, 0x4c]),
    ];
    if (options?.withOriginal !== false)
      parts.push(enc.encode(JSON.stringify(report)));
    const payloads: Obj = {};
    const commitments: string[] = [];
    for (const bytes of parts) {
      const digest = await sha256Hex(bytes);
      commitments.push(digest);
      payloads[digest] = b64url(bytes);
    }
    return {
      header: {
        record_type: "published_capsule",
        subject_ref: capsule.capsule_id,
        payload_commitments: commitments,
      },
      payloads,
      capsuleId: capsule.capsule_id as string,
    };
  }

  it("resolveCarriedInput rejects whichever digest fails, original in the payloads", async () => {
    const { header, payloads } = await carried();
    expect(
      await everyFailureRejects(
        () => resolveCarriedInput(header, payloads),
        ["digest"],
      ),
    ).toBeGreaterThan(0);
  });

  it("resolveCarriedInput rejects whichever digest fails, original attached at disclose time", async () => {
    const { header, payloads, capsuleId } = await carried({
      withOriginal: false,
    });
    const originals = {
      [capsuleId]: b64url(enc.encode(JSON.stringify(report))),
    };
    expect(
      await resolveCarriedInput(header, payloads, originals),
    ).toMatchObject({ state: "disclosed" });
    expect(
      await everyFailureRejects(
        () => resolveCarriedInput(header, payloads, originals),
        ["digest"],
      ),
    ).toBeGreaterThan(0);
  });

  it("carriedCapsuleCommitment rejects whichever digest fails", async () => {
    const { header, payloads } = await carried();
    expect(
      await everyFailureRejects(
        () => carriedCapsuleCommitment(header, payloads),
        ["digest"],
      ),
    ).toBeGreaterThan(0);
  });

  it("still reads a capsule that does not recompute to its id as a mismatch, with a working WebCrypto", async () => {
    const { header, payloads } = await carried({ tamperCapsule: true });
    expect(await resolveCarriedInput(header, payloads)).toEqual({
      state: "disclosure_mismatch",
    });
    expect(await carriedCapsuleCommitment(header, payloads)).toBeUndefined();
  });
});
