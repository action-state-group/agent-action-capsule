// Caller-trusted checkpoint keys. The ML-DSA Bundles are
// go/bundle/testdata/checkpoint_keys.json, written by the Go tests: CLL's
// TypeScript release verifies ML-DSA but does not sign it.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { checkpointMetadata, type TrustedKey } from "@action-state-group/cll";
import { build } from "esbuild";
import { describe, expect, it } from "vitest";
import {
  buildEvidenceBundle,
  buildVerifiedBundleContext,
  recordLoggedUnderCheckpoint,
  verifyBundle,
  type BundleInclusionProof,
  type BundleRangeProof,
  type ProofSource,
  type VerifyBundleOptions,
} from "../src/bundle.js";
import { verifyComposed, type ComposedOptions } from "../src/composed.js";
import { verifyParentLogWitness } from "../src/parent-witness.js";
import { capsule, LOG_ID, LOG_KEY, makeLog, Records } from "./producer-log.js";

type Obj = Record<string, unknown>;
type Fixture = {
  name: string;
  log_id: string;
  public_key: string;
  other_key: string;
  bundle: Obj;
  parent_cose: string;
  earlier: Obj;
  composed: Obj;
};

/** A ProofSource over the fixture Bundle's own records and proofs. */
const sourceOf = (bundle: Obj): ProofSource => {
  const certificate = bundle.completeness_certificate as Obj;
  const memberships = certificate.memberships as Record<
    string,
    { log_coordinates: { seq: number }; inclusion_proof: unknown }
  >;
  const records = bundle.records as Obj[];
  const seqOf = (record: Obj) =>
    memberships[record.capsule_id as string]!.log_coordinates.seq;
  const ordered = [...records].sort((a, b) => seqOf(a) - seqOf(b));
  return {
    checkpoint: async () =>
      Uint8Array.from(
        Buffer.from((bundle.checkpoint as Obj).cose as string, "base64url"),
      ),
    leaves: async () => ordered.map((r) => hex(r.capsule_id as string)),
    record: async (capsuleId) => {
      const found = records.find((r) => r.capsule_id === capsuleId);
      if (found === undefined) return undefined;
      const { signature, key_id: _keyId, ...capsule } = found;
      return {
        capsule: Buffer.from(JSON.stringify(capsule)),
        producerEnvelope: hex(signature as string),
      };
    },
    inclusionProof: async (seq) =>
      memberships[ordered[seq - 1]!.capsule_id as string]!
        .inclusion_proof as BundleInclusionProof,
    rangeProof: async () => certificate.range_proof as BundleRangeProof,
  };
};

const fixtures = JSON.parse(
  readFileSync(
    resolve(
      import.meta.dirname,
      "../../go/bundle/testdata/checkpoint_keys.json",
    ),
    "utf8",
  ),
) as Fixture[];
const hex = (value: string) => Uint8Array.from(Buffer.from(value, "hex"));
const trusted = (f: Fixture): TrustedKey => ({
  logId: f.log_id,
  publicKey: hex(f.public_key),
});
const wrong = (f: Fixture): [string, TrustedKey[]][] => [
  ["an empty list", []],
  ["another key", [{ logId: f.log_id, publicKey: hex(f.other_key) }]],
  ["another log", [{ logId: "another-log", publicKey: hex(f.public_key) }]],
];
const strict = async (bundle: unknown, options: VerifyBundleOptions = {}) =>
  (await verifyBundle(bundle, { ...options, strict: true })).strict;

describe.each(fixtures)("$name checkpoint", (f) => {
  it("verifies under its trusted key", async () => {
    const options = { checkpointKeys: [trusted(f)] };
    expect((await strict(f.bundle, options)).verdict).toBe("VALID");
    const plain = await verifyBundle(f.bundle, options);
    expect(plain.perRecordMembership).toEqual({
      status: "pass",
      findings: [],
    });
    const first = (f.bundle.records as Obj[])[0]!.capsule_id;
    expect(
      await recordLoggedUnderCheckpoint(
        f.bundle,
        first,
        options.checkpointKeys,
      ),
    ).toBeDefined();
    expect(await recordLoggedUnderCheckpoint(f.bundle, first)).toBeUndefined();
  });

  it("verifies in a context as verifyBundle does", async () => {
    const options = { checkpointKeys: [trusted(f)] };
    const context = await buildVerifiedBundleContext(f.bundle, options);
    expect(context.strict).toEqual(await strict(f.bundle, options));
    expect(context.strict!.verdict).toBe("VALID");
    expect(context.verification.perRecordMembership).toEqual({
      status: "pass",
      findings: [],
    });
  });

  it("is invalid in a context when its signature is altered", async () => {
    const stated = f.bundle.checkpoint as Obj;
    const cose = Buffer.from(stated.cose as string, "base64url");
    cose[cose.length - 1]! ^= 1;
    const context = await buildVerifiedBundleContext(
      {
        ...f.bundle,
        checkpoint: { ...stated, cose: cose.toString("base64url") },
      },
      { checkpointKeys: [trusted(f)] },
    );
    expect(context.strict!.verdict).toBe("INVALID");
    expect(
      context.strict!.claims.find((c) => c.name === "checkpoint")!.findings,
    ).toEqual(["checkpoint_signature_invalid"]);
  });

  it("builds only under its trusted key", async () => {
    const root = f.bundle.root as string;
    const build = (checkpointKeys?: TrustedKey[]) =>
      buildEvidenceBundle(sourceOf(f.bundle), {
        root,
        intervalFrom: 1,
        ...(checkpointKeys === undefined ? {} : { checkpointKeys }),
      });
    expect((await build([trusted(f)])).checkpoint).toEqual(f.bundle.checkpoint);
    for (const [, keys] of [["no list", undefined] as const, ...wrong(f)])
      await expect(build(keys)).rejects.toThrow(
        "the checkpoint does not verify",
      );
  });

  it("gives composed joins their checkpoint sides", async () => {
    const keys = [trusted(f)];
    for (const composed of [
      await verifyComposed(f.composed, verifyBundle, { checkpointKeys: keys }),
      (
        await verifyBundle(
          {
            ...f.bundle,
            extensions: { "composed/v1": f.composed },
          },
          { checkpointKeys: keys },
        )
      ).extensions[0]!.composed!,
    ]) {
      if (composed.malformed) throw new Error("malformed");
      expect(composed.joins[0]!.derived).toBe("one_sided");
      expect(composed.joins[0]!.keySources!.map((s) => s.source)).toEqual([
        "log_checkpoint",
        "log_checkpoint",
      ]);
    }
    // A member verifier that drops every option cannot widen the trust list.
    for (const options of [{}, { checkpointKeys: [] }]) {
      const composed = await verifyComposed(
        f.composed,
        (member) => verifyBundle(member),
        options,
      );
      if (composed.malformed) throw new Error("malformed");
      expect(composed.joins[0]!.result).toBe("not_derivable");
    }
  });

  it("passes the keys from strict mode to the parent witness", async () => {
    const stated = f.bundle.checkpoint as Obj;
    const parent = {
      logId: "another-log",
      publicKey: hex(f.public_key),
    };
    const size = Number(
      (await checkpointMetadata(
        Uint8Array.from(Buffer.from(f.parent_cose, "base64url")),
        [parent],
      ))!.size,
    );
    const bundle = {
      ...f.bundle,
      extensions: {
        "parent-log-witness/v1": {
          log_id: stated.log_id,
          size: 1,
          salt: "s",
          index: 0,
          path: [],
          earlier: f.earlier,
          parent: {
            log_id: "another-log",
            checkpoint: { cose: f.parent_cose },
            entry_index: 0,
            inclusion_proof: {
              v: 1,
              kind: "inclusion",
              size,
              leaf_index: 0,
              witness: [],
              peaks_left: [],
              peaks_right: [],
            },
          },
        },
      },
    };
    const findings = async (checkpointKeys: TrustedKey[]) =>
      (await strict(bundle, { checkpointKeys })).parentWitness!.findings;
    expect(await findings([trusted(f)])).toEqual(["checkpoint_unverified"]);
    expect(await findings([trusted(f), parent])).toEqual([
      "parent_witness_entry_not_included",
    ]);
  });

  it.each([["no list", undefined], ...wrong(f)])(
    "reads as unverified with %s",
    async (_label, checkpointKeys) => {
      const options = checkpointKeys === undefined ? {} : { checkpointKeys };
      expect((await strict(f.bundle, options)).verdict).toBe("INCOMPLETE");
      expect(
        (await verifyBundle(f.bundle, options)).perRecordMembership,
      ).toEqual({ status: "withheld", findings: ["checkpoint_unverified"] });
      expect(
        (await buildVerifiedBundleContext(f.bundle, options)).strict!.verdict,
      ).toBe("INCOMPLETE");
    },
  );

  it("reaches the parent witness's parent checkpoint", async () => {
    const cose = Uint8Array.from(
      Buffer.from((f.bundle.checkpoint as Obj).cose as string, "base64url"),
    );
    const meta = (await checkpointMetadata(cose, [trusted(f)]))!;
    const signed = {
      log_id: meta.logId,
      mmr_size: Number(meta.size),
      root: meta.root,
      key_id: meta.keyId,
      timestamp: meta.timestamp,
      prev_size: Number(meta.previousSize),
      prev_root: meta.previousRoot,
    };
    // The members beside the checkpoint are well formed, so a verifier
    // without the key has nothing to reject; the parent log_id names no log it
    // signed.
    const stated = {
      checkpoint: { cose: (f.bundle.checkpoint as Obj).cose },
      log_id: "another-log",
      entry_index: 0,
      inclusion_proof: {
        v: 1,
        kind: "inclusion",
        leaf_index: 0,
        size: signed.mmr_size,
        witness: [],
        peaks_left: [],
        peaks_right: [],
      },
    };
    const block = {
      log_id: signed.log_id,
      size: signed.mmr_size,
      salt: "s",
      index: 0,
      path: [],
      parent: stated,
    };
    expect(
      (await verifyParentLogWitness(block, signed, cose)).findings,
    ).toEqual(["checkpoint_unverified"]);
    expect(
      (
        await verifyParentLogWitness(block, signed, cose, undefined, [
          trusted(f),
        ])
      ).findings,
    ).toEqual(["parent_witness_parent_log_id_mismatch"]);
  });

  it("keeps the keys it was called with", async () => {
    const key = trusted(f);
    const keys = [key];
    const pending = strict(f.bundle, { checkpointKeys: keys });
    const context = buildVerifiedBundleContext(f.bundle, {
      checkpointKeys: keys,
    });
    key.publicKey.fill(0);
    keys.length = 0;
    expect((await pending).verdict).toBe("VALID");
    expect((await context).strict!.verdict).toBe("VALID");
  });
});

describe("an Ed25519 checkpoint", () => {
  const built = async (checkpointKeys?: TrustedKey[]) => {
    const records = new Records();
    const record = await capsule("a");
    records.put(record);
    const source = await makeLog([record.capsule_id as string], records);
    return buildEvidenceBundle(source, {
      root: record.capsule_id as string,
      intervalFrom: 1,
      ...(checkpointKeys === undefined ? {} : { checkpointKeys }),
    });
  };
  const own = { logId: LOG_ID, publicKey: LOG_KEY.publicKey };

  it("builds with no list or its key, and not under an empty list", async () => {
    await expect(built()).resolves.toBeDefined();
    await expect(built([own])).resolves.toBeDefined();
    await expect(built([])).rejects.toThrow("the checkpoint does not verify");
  });

  it("reads as unverified under an empty list, and unchanged without one", async () => {
    const bundle = await built();
    expect((await strict(bundle, { checkpointKeys: [] })).verdict).toBe(
      "INCOMPLETE",
    );
    expect((await strict(bundle)).verdict).toBe("VALID");
    const context = async (checkpointKeys?: TrustedKey[]) =>
      (
        await buildVerifiedBundleContext(
          bundle,
          checkpointKeys === undefined ? {} : { checkpointKeys },
        )
      ).strict!.verdict;
    expect(await context([])).toBe("INCOMPLETE");
    expect(await context()).toBe("VALID");
  });
});

// The browser entry as a page bundles it: CLL resolves to its browser
// condition. Whether that verifies an ML-DSA checkpoint depends on the
// installed CLL (0.6.0 does not; a later one does), so the expected verdict is
// what CLL's own browser entry says. It becomes VALID outright once such a
// release is pinned (agent-action-capsule#902).
describe("the browser entry", () => {
  it("takes Ed25519 keys, and reads an ML-DSA checkpoint as its CLL does", async () => {
    const result = await build({
      stdin: {
        contents:
          'export { verifyBundle, buildVerifiedBundleContext } from "./src/bundle.ts";' +
          'export { checkpointOutcome } from "@action-state-group/cll";',
        resolveDir: resolve(import.meta.dirname, ".."),
        loader: "ts",
      },
      bundle: true,
      format: "esm",
      platform: "browser",
      write: false,
    });
    const page = (await import(
      `data:text/javascript;base64,${Buffer.from(result.outputFiles[0]!.contents).toString("base64")}`
    )) as {
      verifyBundle: typeof verifyBundle;
      buildVerifiedBundleContext: typeof buildVerifiedBundleContext;
      checkpointOutcome: (
        cose: Uint8Array,
        trustedKeys?: readonly TrustedKey[],
      ) => Promise<string>;
    };
    const records = new Records();
    const record = await capsule("a");
    records.put(record);
    const bundle = await buildEvidenceBundle(
      await makeLog([record.capsule_id as string], records),
      { root: record.capsule_id as string, intervalFrom: 1 },
    );
    const own = { logId: LOG_ID, publicKey: LOG_KEY.publicKey };
    for (const [checkpointKeys, verdict] of [
      [undefined, "VALID"],
      [[own], "VALID"],
      [[], "INCOMPLETE"],
    ] as const) {
      const options =
        checkpointKeys === undefined
          ? {}
          : { checkpointKeys: [...checkpointKeys] };
      expect(
        (await page.verifyBundle(bundle, { ...options, strict: true })).strict
          ?.verdict,
      ).toBe(verdict);
      expect(
        (await page.buildVerifiedBundleContext(bundle, options)).strict
          ?.verdict,
      ).toBe(verdict);
    }
    const mlDsa = fixtures[0]!;
    const outcome = await page.checkpointOutcome(
      Buffer.from((mlDsa.bundle.checkpoint as Obj).cose as string, "base64url"),
      [trusted(mlDsa)],
    );
    // The checkpoint is good: a CLL that does not verify it must say only that
    // it has no key it can use.
    expect(["verified", "no-covering-key"]).toContain(outcome);
    const cases: [VerifyBundleOptions, string][] = [
      [{}, "INCOMPLETE"],
      [{ checkpointKeys: [] }, "INCOMPLETE"],
      [
        { checkpointKeys: [trusted(mlDsa)] },
        outcome === "verified" ? "VALID" : "INCOMPLETE",
      ],
    ];
    for (const [options, verdict] of cases)
      expect(
        (await page.verifyBundle(mlDsa.bundle, { ...options, strict: true }))
          .strict?.verdict,
      ).toBe(verdict);
  });
});

it("reaches a composed block's member Bundles", async () => {
  const { cases } = JSON.parse(
    readFileSync(
      resolve(
        import.meta.dirname,
        "../../vectors/bundle/composed/vectors.json",
      ),
      "utf8",
    ),
  ) as { cases: { container: Obj }[] };
  const composedOf = async (
    container: Obj,
    options: VerifyBundleOptions = {},
  ) => {
    const composed = (await verifyBundle(container, options)).extensions.find(
      (extension) => extension.kind === "composed/v1",
    )?.composed;
    return composed?.malformed === false ? composed : undefined;
  };
  let members = 0;
  for (const { container } of cases) {
    const before = await composedOf(container);
    const after = await composedOf(container, { checkpointKeys: [] });
    for (const [index, member] of (before?.members ?? []).entries()) {
      const claim = member.bundle?.perRecordMembership;
      if (claim?.status !== "pass" || claim.findings.length) continue;
      members += 1;
      // An empty list covers no checkpoint, so the member's was not checked.
      expect(after!.members[index]!.bundle!.perRecordMembership).toEqual({
        status: "withheld",
        findings: ["checkpoint_unverified"],
      });
    }
  }
  expect(members).toBeGreaterThan(0);

  // The direct entry, with a member verifier that takes no keys.
  const claims = async (container: Obj, options: ComposedOptions) => {
    const composed = await verifyComposed(
      (container.extensions as Obj)["composed/v1"],
      (member) => verifyBundle(member),
      options,
    );
    return composed.malformed
      ? []
      : composed.members.map((m) => m.bundle?.perRecordMembership);
  };
  let direct = 0;
  for (const { container } of cases) {
    const before = await claims(container, {});
    const after = await claims(container, { checkpointKeys: [] });
    before.forEach((claim, index) => {
      if (claim?.status !== "pass" || claim.findings.length) return;
      direct += 1;
      expect(after[index]!.findings).toEqual(["checkpoint_unverified"]);
    });
  }
  expect(direct).toBeGreaterThan(0);
});
