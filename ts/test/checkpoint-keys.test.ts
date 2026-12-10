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
  recordLoggedUnderCheckpoint,
  verifyBundle,
  type VerifyBundleOptions,
} from "../src/bundle.js";
import { verifyParentLogWitness } from "../src/parent-witness.js";
import { capsule, LOG_ID, LOG_KEY, makeLog, Records } from "./producer-log.js";

type Obj = Record<string, unknown>;
type Fixture = {
  name: string;
  log_id: string;
  public_key: string;
  other_key: string;
  bundle: Obj;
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

  it.each([["no list", undefined], ...wrong(f)])(
    "is refused with %s",
    async (_label, checkpointKeys) => {
      const options = checkpointKeys === undefined ? {} : { checkpointKeys };
      expect((await strict(f.bundle, options)).verdict).toBe("INVALID");
      expect(
        (await verifyBundle(f.bundle, options)).perRecordMembership.findings,
      ).toEqual(["checkpoint_authentication_invalid"]);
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
    const stated = {
      checkpoint: { cose: (f.bundle.checkpoint as Obj).cose },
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
    ).toEqual(["parent_witness_parent_checkpoint_signature_invalid"]);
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
    key.publicKey.fill(0);
    keys.length = 0;
    expect((await pending).verdict).toBe("VALID");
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

  it("is refused under an empty list, and unchanged without one", async () => {
    const bundle = await built();
    expect((await strict(bundle, { checkpointKeys: [] })).verdict).toBe(
      "INVALID",
    );
    expect((await strict(bundle)).verdict).toBe("VALID");
  });
});

// The browser entry as a page bundles it: CLL resolves to its browser
// condition, whose verifier takes no keys.
describe("the browser entry", () => {
  it("refuses an explicit key list and still verifies without one", async () => {
    const result = await build({
      stdin: {
        contents: 'export { verifyBundle } from "./src/bundle.ts";',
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
    )) as { verifyBundle: typeof verifyBundle };
    const records = new Records();
    const record = await capsule("a");
    records.put(record);
    const bundle = await buildEvidenceBundle(
      await makeLog([record.capsule_id as string], records),
      { root: record.capsule_id as string, intervalFrom: 1 },
    );
    for (const checkpointKeys of [[], [trusted(fixtures[0]!)]])
      await expect(
        page.verifyBundle(bundle, { checkpointKeys }),
      ).rejects.toThrow("checkpointKeys needs the Node entry");
    expect(
      (await page.verifyBundle(bundle, { strict: true })).strict?.verdict,
    ).toBe("VALID");
    expect(
      (await page.verifyBundle(fixtures[0]!.bundle, { strict: true })).strict
        ?.verdict,
    ).toBe("INVALID");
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
      expect(after!.members[index]!.bundle!.perRecordMembership.status).toBe(
        "fail",
      );
    }
  }
  expect(members).toBeGreaterThan(0);
});
