import { createPrivateKey, createPublicKey, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { checkpointOutcome } from "@action-state-group/cll";
import { describe, expect, it } from "vitest";
import {
  buildVerifiedBundleContext,
  bundleDigest,
  decodeFragment,
  verifyBundle,
  type ClaimResult,
} from "../src/bundle.js";
import { composedDigest } from "../src/composed.js";
import {
  CborMap,
  CborTag,
  decodeWellFormedItem,
  type CborValue,
} from "../src/cose-receipt.js";
import {
  bundleDrawable,
  bundleVerified,
  verificationBanner,
  verificationCheckLists,
} from "../src/verification-page.js";
import { batchCases, type Obj } from "./helpers/verifier-batch.js";

// A checkpoint that states a later form's content type under a signature that
// holds was not read: what rests on it is withheld and labelled
// `checkpoint_later_form`. Everything that does not need its contents is still
// checked, and can still fail.

const shared = (
  decodeFragment(
    readFileSync(
      resolve(import.meta.dirname, "../../vectors/bundle/strict/vectors.json"),
    ).toString("base64url"),
  ) as {
    checkpoint_outcomes: {
      keys: Record<string, { log_id: string; public_key_hex: string }>;
      cases: { id: string; bundle: Obj }[];
    };
  }
).checkpoint_outcomes;
const earlier = (
  batchCases() as unknown as {
    earlier_form_checkpoint: { id: string; bundle: Obj }[];
  }
).earlier_form_checkpoint;
const bundleOf = (id: string): Obj =>
  structuredClone(
    [...shared.cases, ...earlier].find((c) => c.id === id)!.bundle,
  );

// A PKCS #8 Ed25519 key is this prefix and its 32-octet seed.
const privateKey = createPrivateKey({
  key: Buffer.concat([
    Buffer.from("302e020100300506032b657004220420", "hex"),
    Buffer.alloc(32, 7),
  ]),
  format: "der",
  type: "pkcs8",
});
const publicKey = Uint8Array.from(
  createPublicKey(privateKey)
    .export({ format: "der", type: "spki" })
    .subarray(-32),
);
const keysFor = (...logIds: string[]) =>
  logIds.map((logId) => ({ logId, publicKey }));
const sharedKey = (name: string) => ({
  logId: shared.keys[name]!.log_id,
  publicKey: Uint8Array.from(
    Buffer.from(shared.keys[name]!.public_key_hex, "hex"),
  ),
});

/** The shortest-form CBOR of what a checkpoint holds. */
function encode(value: unknown): Buffer {
  const head = (major: number, n: number): Buffer =>
    n < 24
      ? Buffer.from([(major << 5) | n])
      : n < 256
        ? Buffer.from([(major << 5) | 24, n])
        : Buffer.from([(major << 5) | 25, n >> 8, n & 255]);
  if (typeof value === "bigint" || typeof value === "number") {
    const n = Number(value);
    return n < 0 ? head(1, -1 - n) : head(0, n);
  }
  if (typeof value === "string")
    return Buffer.concat([
      head(3, Buffer.byteLength(value)),
      Buffer.from(value),
    ]);
  if (value instanceof Uint8Array)
    return Buffer.concat([head(2, value.length), value]);
  if (Array.isArray(value))
    return Buffer.concat([head(4, value.length), ...value.map(encode)]);
  if (value instanceof CborMap)
    return Buffer.concat([
      head(5, value.entries.length),
      ...value.entries.flatMap(([k, v]) => [encode(k), encode(v)]),
    ]);
  throw new Error(`cannot encode ${String(value)}`);
}
const entriesOf = (octets: Uint8Array): [CborValue, CborValue][] =>
  (decodeWellFormedItem(octets, true) as CborMap).entries.map(([k, v]) => [
    k,
    v,
  ]);

const V2 = "application/cll-checkpoint-v2";
const TODAY = "application/cll-checkpoint+cbor";
interface Edit {
  contentType?: string;
  payload?: (claims: Uint8Array) => Uint8Array;
  alter?: boolean;
}

/** Sign a stated checkpoint's statement again, under this test's key. */
function resign(stated: unknown, edit: Edit = {}): void {
  const checkpoint = stated as { cose: string; key_id: string };
  checkpoint.key_id = Buffer.from(publicKey).toString("hex");
  const [header, unprotected, claims] = (
    decodeWellFormedItem(
      Uint8Array.from(Buffer.from(checkpoint.cose, "base64url")),
      true,
    ) as CborTag
  ).value as [Uint8Array, CborMap, Uint8Array];
  const cwt = entriesOf(header).find(([k]) => k === 15n)![1] as CborMap;
  const issuer = cwt.entries.find(([k]) => k === 1n)![1];
  const map = (...entries: [unknown, unknown][]) =>
    new CborMap(entries as [CborValue, CborValue][]);
  const protectedHeader = encode(
    map(
      [1n, -8n],
      [3n, edit.contentType ?? V2],
      [4n, publicKey],
      // The draft -01 cases name another subject; a trusted key is for one log.
      [15n, map([1n, issuer], [2n, issuer])],
    ),
  );
  const payload = edit.payload?.(claims) ?? claims;
  const signature = sign(
    null,
    encode(["Signature1", protectedHeader, new Uint8Array(), payload]),
    privateKey,
  );
  if (edit.alter) signature[0]! ^= 1;
  checkpoint.cose = Buffer.concat([
    Buffer.from([0xd2]),
    encode([protectedHeader, unprotected, payload, signature]),
  ]).toString("base64url");
}

const claim = ({ status, findings }: ClaimResult) => ({
  status,
  findings: [...findings],
});
const withheld = (...findings: string[]) => ({ status: "withheld", findings });
const LATER = "checkpoint_later_form";
const WITHHELD = withheld("checkpoint_unverified", LATER);
const SENTENCE =
  "This checkpoint says it's in a form this program doesn't know, so I couldn't check it. A newer version may be able to.";
const checkpointKeys = keysFor("log:strict-vectors");

const resigned = (id: string, edit?: Edit): Obj => {
  const bundle = bundleOf(id);
  resign(bundle.checkpoint, edit);
  return bundle;
};
const parentBlock = (bundle: Obj) =>
  (bundle.extensions as Record<string, Record<string, Obj>>)[
    "parent-log-witness/v1"
  ]!;
const strictOf = async (bundle: Obj, keys = checkpointKeys) => {
  const result = await verifyBundle(bundle, {
    strict: true,
    checkpointKeys: keys,
  });
  return {
    ...result.strict,
    named: (name: string) =>
      claim(result.strict.claims.find((c) => c.name === name)!),
  };
};

// A released cll without the outcome calls a later form malformed. cll is asked
// itself: a fault in src/ must not skip these tests.
const named =
  ((await checkpointOutcome(
    Uint8Array.from(
      Buffer.from(
        (resigned("eddsa-covering-key").checkpoint as { cose: string }).cose,
        "base64url",
      ),
    ),
    checkpointKeys,
  )) as string) === "later-form";

describe.skipIf(!named)("a checkpoint of a later form", () => {
  it.each([
    ["its own claims", undefined],
    ["no claims map", () => Uint8Array.of(0)],
  ] as const)("is withheld with its own finding: %s", async (_, payload) => {
    const bundle = resigned(
      "eddsa-covering-key",
      payload === undefined ? {} : { payload },
    );
    const plain = await verifyBundle(bundle, { checkpointKeys });
    expect(claim(plain.intervalCoverage)).toEqual(WITHHELD);
    expect(claim(plain.perRecordMembership)).toEqual(WITHHELD);
    const strict = await strictOf(bundle);
    expect(strict.verdict).toBe("INCOMPLETE");
    expect(strict.named("checkpoint")).toEqual(withheld(LATER));
    expect(strict.named("interval_coverage")).toEqual(WITHHELD);
    expect(strict.named("per_record_membership")).toEqual(WITHHELD);
    expect(claim(strict.witnesses!)).toEqual(
      withheld("witness_receipt_absent"),
    );
  });

  it("withholds receipts unless one is no receipt at all", async () => {
    const bundle = resigned("eddsa-covering-key");
    const receipt = {
      ts_url: "https://witness.example",
      entry_hash: "00",
      receipt_b64: "AA==",
      leaf_index: 0,
      tree_size: 1,
    };
    (bundle.checkpoint as Obj).witnesses = [receipt];
    const good = await strictOf(bundle);
    expect(good.verdict).toBe("INCOMPLETE");
    expect(claim(good.witnesses!)).toEqual(WITHHELD);
    (bundle.checkpoint as Obj).witnesses = [
      receipt,
      { ts_url: "https://witness.example" },
    ];
    const bad = await strictOf(bundle);
    expect(bad.verdict).toBe("INVALID");
    expect(claim(bad.witnesses!)).toEqual({
      status: "fail",
      findings: ["witness_receipt_malformed:1"],
    });
  });

  it.each<[string, ((block: Record<string, Obj>) => void) | undefined]>([
    ["parent_witness_malformed", undefined],
    [
      "parent_witness_path_malformed",
      (b) => Object.assign(b, { path: "no list" }),
    ],
    ["parent_witness_leaf_malformed", (b) => Object.assign(b, { salt: "" })],
    [
      "parent_witness_parent_checkpoint_malformed",
      (b) => Object.assign(b.parent!, { checkpoint: { cose: "AA" } }),
    ],
    [
      "parent_witness_parent_checkpoint_signature_invalid",
      (b) => resign(b.parent!.checkpoint, { alter: true }),
    ],
    [
      "parent_witness_entry_not_included",
      (b) => Object.assign(b.parent!, { entry_index: true }),
    ],
  ])("still fails the parent block: %s", async (finding, edit) => {
    const bundle = resigned("parent-witness-covered");
    if (edit === undefined)
      (bundle.extensions as Obj)["parent-log-witness/v1"] = [];
    else edit(parentBlock(bundle));
    const strict = await strictOf(
      bundle,
      keysFor("log:strict-vectors", "log:parent"),
    );
    expect(strict.verdict).toBe("INVALID");
    expect(claim(strict.parentWitness!)).toEqual({
      status: "fail",
      findings: [finding],
    });
  });

  it.each([
    ["the parent's alone", false],
    ["both", true],
  ] as const)(
    "still names an entry that is no receipt under a later parent checkpoint: %s",
    async (_, own) => {
      const bundle = bundleOf("parent-witness-covered");
      const parent = parentBlock(bundle).parent!;
      parent.witnesses = [{ ts_url: "https://witness.example" }];
      // A parent checkpoint that is only not covered by a key is left as it is
      // today.
      const keys = [sharedKey("eddsa"), ...keysFor("log:strict-vectors")];
      const today = await strictOf(bundle, keys);
      expect(claim(today.parentWitness!)).toEqual({
        status: "withheld",
        findings: ["checkpoint_unverified"],
      });
      resign(parent.checkpoint);
      resign(bundle.checkpoint, { contentType: own ? V2 : TODAY });
      const strict = await strictOf(bundle, [
        ...keys,
        ...keysFor("log:parent"),
      ]);
      expect(strict.verdict).toBe("INVALID");
      expect(claim(strict.parentWitness!)).toEqual({
        status: "fail",
        findings: ["witness_receipt_malformed:0"],
      });
    },
  );

  it.each(["eddsa-covering-key", "selected-ml-dsa-no-key"])(
    "is shown on a page as incomplete, with its sentence: %s",
    async (id) => {
      const context = await buildVerifiedBundleContext(resigned(id), {
        checkpointKeys,
      });
      expect(bundleVerified(context.verification)).toBe(false);
      expect(bundleDrawable(context.verification)).toBe(true);
      const banner = verificationBanner(context, []);
      expect(banner.state).toBe("incomplete");
      expect(banner.checkpoint).toBe("unverified");
      expect(banner.refusal).toBeUndefined();
      expect(banner.detail.split(SENTENCE)).toHaveLength(2);
      // Its signature was checked; its form is what the page doesn't know.
      expect(banner.detail).not.toContain("the checkpoint signature");
      const lists = verificationCheckLists(
        context.bundle,
        context.verification,
        { strict: context.strict! },
      );
      expect(lists.failed).toEqual([]);
      expect(lists.page).not.toContain("checkpoint-signature");
      expect(lists.notChecked).toContain("checkpoint-signature");
    },
  );

  it("keeps a producer selection's own note", async () => {
    const bundle = resigned("selected-ml-dsa-no-key");
    const want = withheld(
      "selection_not_checkable",
      "checkpoint_unverified",
      LATER,
    );
    const plain = await verifyBundle(bundle, { checkpointKeys });
    expect(claim(plain.intervalCoverage)).toEqual(want);
    expect(claim(plain.perRecordMembership)).toEqual(WITHHELD);
    const strict = await strictOf(bundle);
    expect(strict.named("interval_coverage")).toEqual(want);
    expect(strict.named("per_record_membership")).toEqual(WITHHELD);
  });

  it("does not hide what fails without its contents", async () => {
    const changed = resigned("eddsa-covering-key");
    (changed.records as Obj[])[0]!.action_type = "changed";
    const records = await strictOf(changed);
    expect(records.verdict).toBe("INVALID");
    expect(records.named("records").status).toBe("fail");
    const context = await buildVerifiedBundleContext(changed, {
      checkpointKeys,
    });
    expect(bundleDrawable(context.verification)).toBe(false);

    const proof = await strictOf(resigned("ml-dsa-no-key-bad-proof"));
    expect(proof.verdict).toBe("INVALID");
    const proofs = ["interval_coverage", "per_record_membership"].map(
      proof.named,
    );
    const failed = proofs.filter((c) => c.status === "fail");
    expect(failed.length).toBeGreaterThan(0);
    expect(failed.flatMap((c) => c.findings)).not.toContain(LATER);

    const missing = resigned("eddsa-covering-key");
    delete (missing.checkpoint as Obj).root;
    expect((await strictOf(missing)).named("checkpoint")).toEqual({
      status: "fail",
      findings: ["checkpoint_field_missing:root"],
    });
    const other = resigned("eddsa-covering-key");
    (other.checkpoint as Obj).log_id = "log:other";
    expect((await strictOf(other)).named("checkpoint")).toEqual({
      status: "fail",
      findings: ["checkpoint_field_mismatch:log_id"],
    });
  });

  it.each([
    ["no list", undefined],
    ["an empty list", []],
    ["another log's key", keysFor("log:other")],
  ])("is only unverified with %s", async (_, keys) => {
    const { strict } = await verifyBundle(resigned("eddsa-covering-key"), {
      strict: true,
      ...(keys === undefined ? {} : { checkpointKeys: keys }),
    });
    expect(strict.verdict).toBe("INCOMPLETE");
    for (const c of strict.claims.filter((c) =>
      ["checkpoint", "interval_coverage", "per_record_membership"].includes(
        c.name,
      ),
    ))
      expect(claim(c)).toEqual(withheld("checkpoint_unverified"));
  });

  it("labels an empty history on its checkpoint alone", async () => {
    const bundle = resigned("earlier-form-empty-history");
    const keys = keysFor((bundle.checkpoint as { log_id: string }).log_id);
    const strict = await strictOf(bundle, keys);
    expect(strict.verdict).toBe("INCOMPLETE");
    expect(strict.named("checkpoint")).toEqual(withheld(LATER));
    expect(strict.named("interval_coverage")).toEqual(withheld("no_records"));
    const context = await buildVerifiedBundleContext(bundle, {
      checkpointKeys: keys,
    });
    expect(claim(context.verification.historyCheckpoint!)).toEqual(
      withheld(LATER),
    );
    expect(bundleDrawable(context.verification)).toBe(true);
    const { detail } = verificationBanner(context, []);
    expect(detail).toBe(`${SENTENCE} So no date is given.`);
  });

  const both = keysFor("log:strict-vectors", "log:parent");
  const notHeld = {
    status: "fail",
    findings: ["parent_witness_entry_not_included"],
  };
  const parts = (bundle: Obj): [string, Obj][] => [
    ["checkpoint", bundle],
    ...Object.entries(parentBlock(bundle)).filter(
      ([name]) => name === "parent" || name === "earlier",
    ),
  ];
  // The leaf commits to the octets of the Bundle's or the earlier checkpoint,
  // so a statement signed again is not the one the parent log holds: that still
  // fails. Without the parent log's key that entry is not checked.
  it.each([
    ["parent", "parent-witness-covered", both, WITHHELD],
    ["checkpoint", "parent-witness-covered", both, notHeld],
    ["checkpoint", "parent-witness-covered", checkpointKeys, WITHHELD],
    ["earlier", "parent-witness-earlier-uncovered", both, notHeld],
    ["earlier", "parent-witness-earlier-uncovered", checkpointKeys, WITHHELD],
  ])("labels the parent-log witness: %s", async (part, id, keys, want) => {
    const bundle = bundleOf(id);
    // One key signs them all: another signer is a failure of its own.
    for (const [name, stated] of parts(bundle))
      resign(stated.checkpoint, { contentType: name === part ? V2 : TODAY });
    const strict = await strictOf(bundle, keys);
    expect(claim(strict.parentWitness!)).toEqual(want);
    expect(strict.verdict).toBe(
      want.status === "fail" ? "INVALID" : "INCOMPLETE",
    );
  });

  // The signed header of a later form names its log and key, so a stated copy
  // that differs is wrong whatever the payload holds.
  it("compares the log its signature covers", async () => {
    const bundle = resigned("eddsa-covering-key");
    (bundle.checkpoint as Obj).log_id = "log:other";
    (bundle.completeness_certificate as Obj).log_id = "log:other";
    const plain = await verifyBundle(bundle, { checkpointKeys });
    expect(claim(plain.intervalCoverage)).toEqual({
      status: "fail",
      findings: ["checkpoint_authentication_invalid"],
    });
    const strict = await strictOf(bundle);
    expect(strict.verdict).toBe("INVALID");
    expect(strict.named("checkpoint")).toEqual({
      status: "fail",
      findings: ["checkpoint_field_mismatch:log_id"],
    });
  });

  it("compares the key its signature was made with", async () => {
    const bundle = resigned("eddsa-covering-key");
    (bundle.checkpoint as Obj).key_id = "00".repeat(32);
    const strict = await strictOf(bundle);
    expect(strict.verdict).toBe("INVALID");
    expect(strict.named("checkpoint")).toEqual({
      status: "fail",
      findings: ["checkpoint_field_mismatch:key_id"],
    });
  });

  const covered = "parent-witness-covered";
  it.each([
    [covered, "parent", "", "parent_witness_parent_signer_differs"],
    [covered, "checkpoint", "", "parent_witness_parent_signer_differs"],
    [
      "parent-witness-earlier-uncovered",
      "earlier",
      "",
      "parent_witness_earlier_checkpoint_not_this_log",
    ],
    [covered, "parent", "log:other", "parent_witness_parent_log_id_mismatch"],
    [
      covered,
      "block",
      "log:other",
      "parent_witness_leaf_does_not_name_this_checkpoint",
    ],
  ])(
    "compares the parent block's log and key: %s, %s%s",
    async (id, part, logId, finding) => {
      const bundle = bundleOf(id);
      // Without a log to change, the others keep the key the shared case signed
      // them with.
      for (const [name, stated] of parts(bundle))
        if (logId !== "" || name === part) resign(stated.checkpoint);
      const block = parentBlock(bundle);
      if (logId !== "")
        Object.assign(part === "block" ? block : block[part]!, {
          log_id: logId,
        });
      const strict = await strictOf(bundle, [
        sharedKey("eddsa"),
        sharedKey("eddsa-for-the-parent-log"),
        ...both,
      ]);
      expect(strict.verdict).toBe("INVALID");
      expect(claim(strict.parentWitness!)).toEqual({
        status: "fail",
        findings: [finding],
      });
    },
  );

  it("labels a join whose key would come from it", async () => {
    const bundle = bundleOf("earlier-form-key-from-checkpoint");
    const block = (bundle.extensions as Record<string, Obj>)["composed/v1"]!;
    const members = block.members as { digest: string; bundle: Obj }[];
    const member = members.find(
      (m) => !("signature" in (m.bundle.records as Obj[])[0]!),
    )!;
    resign(member.bundle.checkpoint);
    member.digest = await bundleDigest(member.bundle);
    block.composed_digest = await composedDigest(block);
    const result = await verifyBundle(bundle, {
      checkpointKeys: keysFor(
        ...members.map(
          (m) => (m.bundle.checkpoint as { log_id: string }).log_id,
        ),
      ),
    });
    const composed = result.extensions.find((e) => e.composed)!.composed!;
    expect(composed.status).toBe("withheld");
    if (composed.malformed) throw new Error("malformed block");
    expect(composed.joins.map((j) => [j.result, j.findings])).toEqual([
      ["not_derivable", [LATER]],
    ]);
  });
});

// What is altered, or not marked as a later form, fails as it always has.
describe("only a later form's own mark counts", () => {
  const CURRENT = "application/cll-checkpoint+cbor";
  const commitment = (value: unknown) => (claims: Uint8Array) =>
    encode(
      new CborMap(
        entriesOf(claims).flatMap(([k, v]): [CborValue, CborValue][] =>
          k !== "commitment"
            ? [[k, v]]
            : value === undefined
              ? []
              : [[k, value as CborValue]],
        ),
      ),
    );
  it.each<[string, Edit]>([
    ["altered", { alter: true }],
    ["another case", { contentType: "application/cll-checkpoint-V2" }],
    ["a leading zero", { contentType: "application/cll-checkpoint-v02" }],
    ["v1", { contentType: "application/cll-checkpoint-v1" }],
    ["something after it", { contentType: `${V2}+cbor` }],
    ["commitment text", { contentType: CURRENT, payload: commitment("text") }],
    [
      "commitment short",
      { contentType: CURRENT, payload: commitment(new Uint8Array(31)) },
    ],
    [
      "commitment missing",
      { contentType: CURRENT, payload: commitment(undefined) },
    ],
  ])("%s", async (_, edit) => {
    const strict = await strictOf(resigned("eddsa-covering-key", edit));
    expect(strict.verdict).toBe("INVALID");
    expect(strict.named("checkpoint").status).toBe("fail");
    expect(strict.named("interval_coverage").status).toBe("fail");
    expect(strict.claims.flatMap((c) => c.findings)).not.toContain(LATER);
  });

  // The control: signed again in today's form, the same Bundle verifies.
  it("reads today's form as before", async () => {
    const strict = await strictOf(
      resigned("eddsa-covering-key", { contentType: CURRENT }),
    );
    expect(strict.named("interval_coverage").status).toBe("pass");
  });
});
