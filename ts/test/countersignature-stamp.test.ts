import { createHash, sign as edSign } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  bundleProducerKeys,
  COUNTERSIGN_V1,
  classifyCountersignatures,
  declaredProducerKeys,
  countersignV1SigningInput,
  indexCountersigners,
  pinnedCountersignerSource,
  verifyCountersignV1Signature,
} from "../src/countersignature-stamp.js";
import { bundleDigest } from "../src/bundle.js";
import { createEd25519Identity } from "../src/producer-envelope.js";
import { pageModel } from "./helpers/page-model.js";
import { sealEvidenceBundle, TEST_KEYS } from "./helpers/sealed-bundle.js";
import {
  DIRECTORY_SIGNER_KEY_ID,
  countersignerList,
  derivedFixture,
  toHex,
} from "./helpers/derived-fixtures.js";

function testdata(name: string): Buffer {
  return readFileSync(resolve(process.cwd(), "test", "testdata", name));
}

function fixture(name: string): Record<string, unknown> {
  return JSON.parse(testdata(name).toString("utf8")) as Record<string, unknown>;
}

type Entry = {
  type?: string;
  signer: { id: string; key_id: string };
  over: string;
  statement: Record<string, unknown>;
  signature: string;
};

const countersigners = JSON.parse(
  testdata("countersigners.json").toString("utf8"),
) as Array<{ name: string; key_ids: string[] }>;

// The shared countersign/v1 golden vector, vendored byte for byte from
// actionstate main (python/countersign/tests/vectors/countersign-v1.json,
// last changed in 2f57e28f; it moved there from capsule-anchor). The digest is
// pinned so a local edit, or a drift from that copy, fails here.
const ANCHOR_VECTOR = "countersign-v1-anchor-golden.json";
const ANCHOR_VECTOR_SHA256 =
  "8d4ccf3850325267c07bae3f82882185694a719ca822093ac129da11cccc0ca2";
const anchor = fixture(ANCHOR_VECTOR) as unknown as {
  bundle: Record<string, unknown>;
  bundle_digest: string;
  directory: { countersigners: Array<{ name: string; key_ids: string[] }> };
  entry: Entry;
  negative: Array<{
    name: string;
    entry: Entry;
    expect: { signature: "valid" | "invalid"; receipt?: "unverified" };
  }>;
  producer_public_key_hex: string;
  signer_seed_hex: string;
  signing_input: string;
};
const anchorCountersigners = anchor.directory.countersigners;

const statementView = {
  checks: [
    { name: "chain consistency", result: "established" },
    { name: "range membership", result: "failed" },
    { name: "key hygiene", result: "not present" },
  ],
  receipt: "absent",
};

async function signedEntry(
  name: "week-bundle-directory-countersigned.json",
): Promise<{ bundle: Record<string, unknown>; entry: Entry; digest: string }> {
  const bundle = await derivedFixture(name);
  const entry = (bundle.countersignatures as Entry[])[0]!;
  return { bundle, entry, digest: await bundleDigest(bundle) };
}

describe("countersign/v1: capsule-anchor's shared golden vector", () => {
  it("is the pinned anchor copy, byte for byte", () => {
    expect(
      createHash("sha256").update(testdata(ANCHOR_VECTOR)).digest("hex"),
    ).toBe(ANCHOR_VECTOR_SHA256);
  });

  it("recomputes the vector's bundle digest, which the entry signs over", async () => {
    expect(await bundleDigest(anchor.bundle)).toBe(anchor.bundle_digest);
    expect(anchor.entry.over).toBe(anchor.bundle_digest);
  });

  it("reproduces the 4-member signing input byte for byte", () => {
    const { over, signer, statement } = anchor.entry;
    expect(
      new TextDecoder().decode(
        countersignV1SigningInput({
          over,
          signer,
          statement,
          type: "countersign/v1",
        }),
      ),
    ).toBe(anchor.signing_input);
  });

  it("verifies the valid entry and resolves it from the vector's countersigner list", async () => {
    const entry = anchor.entry;
    expect(
      await verifyCountersignV1Signature(
        { ...entry, type: "countersign/v1" },
        entry.signer.key_id,
        entry.signature,
      ),
    ).toBe(true);
    expect(
      await classifyCountersignatures(
        [entry],
        await bundleDigest(anchor.bundle),
        [anchor.producer_public_key_hex],
        anchorCountersigners,
      ),
    ).toMatchObject([
      {
        kind: "resolved",
        name: anchorCountersigners[0]!.name,
        // The stamp does not verify receipts: a present one is unverified.
        statement: { receipt: "unverified" },
      },
    ]);
  });

  it("carries every negative the signing fix requires", () => {
    expect(anchor.negative.map((c) => c.name)).toEqual(
      expect.arrayContaining([
        "flipped-result",
        "digest-only-signature",
        "spoofed-signer-id",
        "signature-without-signer",
        "receipt-for-other-statement",
        "receipt-for-other-statement-no-entry-hash",
      ]),
    );
  });

  it.each(anchor.negative.map((c) => [c.name, c] as const))(
    "negative %s fails the way the vector says",
    async (_name, c) => {
      const result = await classifyCountersignatures(
        [c.entry],
        await bundleDigest(anchor.bundle),
        [anchor.producer_public_key_hex],
        anchorCountersigners,
      );
      if (c.expect.signature === "invalid") {
        expect(result).toEqual([{ kind: "invalid" }]);
      } else {
        expect(c.expect.receipt).toBe("unverified");
        expect(result).toMatchObject([
          { kind: "resolved", statement: { receipt: "unverified" } },
        ]);
      }
    },
  );

  it("verifies an absent or empty type as countersign/v1", async () => {
    const digest = await bundleDigest(anchor.bundle);
    const { type: _type, ...untyped } = anchor.entry;
    for (const entry of [untyped, { ...anchor.entry, type: "" }]) {
      expect(
        await classifyCountersignatures(
          [entry],
          digest,
          [],
          anchorCountersigners,
        ),
      ).toMatchObject([{ kind: "resolved" }]);
    }
  });

  it("rejects a signature whose input bound an empty type", async () => {
    const identity = createEd25519Identity(
      Uint8Array.from(Buffer.from(anchor.signer_seed_hex, "hex")),
    );
    expect(toHex(identity.publicKey)).toBe(anchor.entry.signer.key_id);
    const { over, signer, statement } = anchor.entry;
    const signature = toHex(
      edSign(
        null,
        countersignV1SigningInput({ over, signer, statement, type: "" }),
        identity.privateKey,
      ),
    );
    expect(
      await classifyCountersignatures(
        [{ ...anchor.entry, type: "", signature }],
        await bundleDigest(anchor.bundle),
        [],
        anchorCountersigners,
      ),
    ).toEqual([{ kind: "invalid" }]);
  });

  it("renders the anchor's signer as not independent when it is the producer", async () => {
    expect(
      await classifyCountersignatures(
        [anchor.entry],
        await bundleDigest(anchor.bundle),
        [anchor.entry.signer.key_id],
        anchorCountersigners,
      ),
    ).toMatchObject([{ kind: "not_independent" }]);
  });
});

describe("countersigner source", () => {
  it("keeps the committed list in step with the derived fixtures' signer", () => {
    expect(countersigners).toEqual(countersignerList());
  });

  it("never reads countersigners from a witnesses.json document", () => {
    // Countersigners are not rows of the witness directory: even a
    // real key under countersigners[] of a witnesses.json resolves nothing.
    const witnesses = fixture("witnesses-with-placeholder.json") as {
      countersigners: Array<Record<string, unknown>>;
    };
    const filled = {
      ...witnesses,
      countersigners: [
        { ...witnesses.countersigners[0]!, key_ids: [DIRECTORY_SIGNER_KEY_ID] },
      ],
    };
    expect(indexCountersigners(witnesses).size).toBe(0);
    expect(indexCountersigners(filled).size).toBe(0);
  });

  it("resolves a key listed under two names to neither", () => {
    const listing = countersignerList()[0]!;
    const names = indexCountersigners([
      listing,
      { ...listing, name: "Someone Else" },
    ]);
    expect(names.has(DIRECTORY_SIGNER_KEY_ID)).toBe(false);
  });

  it("reads nothing from a source of the wrong shape", () => {
    expect(indexCountersigners(undefined).size).toBe(0);
    expect(
      indexCountersigners([
        { publicKey: DIRECTORY_SIGNER_KEY_ID, name: "Old Flat Array" },
      ]).size,
    ).toBe(0);
  });

  it("loads a list only against its pinned digest", async () => {
    const bytes = new Uint8Array(testdata("countersigners.json"));
    const pinned = createHash("sha256").update(bytes).digest("hex");
    expect(await pinnedCountersignerSource(bytes, pinned)).toEqual(
      countersigners,
    );
    expect(
      await pinnedCountersignerSource(bytes, "00".repeat(32)),
    ).toBeUndefined();
    const witnessBytes = new Uint8Array(
      testdata("witnesses-with-placeholder.json"),
    );
    expect(
      await pinnedCountersignerSource(
        witnessBytes,
        createHash("sha256").update(witnessBytes).digest("hex"),
      ),
    ).toBeUndefined();
  });
});

describe("classifyCountersignatures", () => {
  it("renders the `none` default when countersignatures[] is absent", async () => {
    const bundle = fixture("week-bundle.json");
    expect(bundle.countersignatures).toBeUndefined();
    const digest = await bundleDigest(bundle);
    expect(await classifyCountersignatures([], digest, [], undefined)).toEqual([
      { kind: "none" },
    ]);
  });

  it("renders the `none` default when countersignatures[] is an empty array", async () => {
    const bundle = await derivedFixture(
      "week-bundle-empty-countersignatures.json",
    );
    expect(bundle.countersignatures).toEqual([]);
    const digest = await bundleDigest(bundle);
    expect(
      await classifyCountersignatures(
        bundle.countersignatures as unknown[],
        digest,
        [],
        undefined,
      ),
    ).toEqual([{ kind: "none" }]);
  });

  it("emits exactly the registry section 15 state names, and none of the old spellings (#414)", async () => {
    const kinds = new Set<string>();
    const collect = (stamps: readonly { kind: string }[]): void => {
      for (const stamp of stamps) kinds.add(stamp.kind);
    };
    const classifyFixture = async (
      name: Parameters<typeof derivedFixture>[0],
    ) => {
      const bundle = await derivedFixture(name);
      const producerKeys = name.includes("producer-countersigned")
        ? [
            (
              bundle.extensions as { "producer-key/v1": { public_key: string } }
            )["producer-key/v1"].public_key,
          ]
        : [];
      return classifyCountersignatures(
        bundle.countersignatures as unknown[],
        await bundleDigest(bundle),
        producerKeys,
        countersigners,
      );
    };
    collect(await classifyCountersignatures([], undefined, [], undefined));
    collect(await classifyFixture("week-bundle-producer-countersigned.json"));
    collect(await classifyFixture("week-bundle-unresolved-countersigned.json"));
    collect(await classifyFixture("week-bundle-directory-countersigned.json"));
    collect(
      await classifyCountersignatures(
        [{ type: "cose-sign1", signature: "AAAA" }],
        await bundleDigest(fixture("week-bundle.json")),
        [],
        countersigners,
      ),
    );
    collect(
      await classifyCountersignatures(
        [{ type: COUNTERSIGN_V1 }],
        await bundleDigest(fixture("week-bundle.json")),
        [],
        countersigners,
      ),
    );
    expect([...kinds].sort()).toEqual([
      "invalid",
      "none",
      "not_independent",
      "resolved",
      "unresolved_signer",
      "unverified",
    ]);
    for (const old of ["hollow", "not-independent", "unresolved-signer"])
      expect(kinds.has(old)).toBe(false);
  });

  it("classifies the producer's own key as not independent, even when a countersigner list names it", async () => {
    const bundle = await derivedFixture(
      "week-bundle-producer-countersigned.json",
    );
    const digest = await bundleDigest(bundle);
    const producerKey = (
      bundle.extensions as { "producer-key/v1": { public_key: string } }
    )["producer-key/v1"].public_key;
    const listed = [{ name: "Producer Inc", key_ids: [producerKey] }];
    const result = await classifyCountersignatures(
      bundle.countersignatures as unknown[],
      digest,
      [producerKey],
      listed,
    );
    expect(result).toEqual([
      {
        kind: "not_independent",
        keyId: producerKey,
        statement: { ...statementView, recomputedAt: "2026-09-10T00:00:00Z" },
      },
    ]);
  });

  it("ignores a self-reported `independent` member", async () => {
    const bundle = await derivedFixture(
      "week-bundle-producer-countersigned.json",
    );
    const digest = await bundleDigest(bundle);
    const producerKey = (
      bundle.extensions as { "producer-key/v1": { public_key: string } }
    )["producer-key/v1"].public_key;
    const entry = {
      ...(bundle.countersignatures as Entry[])[0]!,
      independent: true,
    };
    const result = await classifyCountersignatures(
      [entry],
      digest,
      [producerKey],
      countersigners,
    );
    expect(result[0]).toMatchObject({ kind: "not_independent" });
  });

  it("resolves a listed signer by key_ids[]; the name comes from the list and the checks from the statement", async () => {
    const { entry, digest } = await signedEntry(
      "week-bundle-directory-countersigned.json",
    );
    const result = await classifyCountersignatures(
      [entry],
      digest,
      [],
      countersigners,
    );
    expect(result).toEqual([
      {
        kind: "resolved",
        keyId: DIRECTORY_SIGNER_KEY_ID,
        name: "Example Countersigners Ltd",
        statement: { ...statementView, recomputedAt: "2026-09-12T00:00:00Z" },
      },
    ]);
  });

  it("resolves a rotated key listed alongside the current one", async () => {
    const { entry, digest } = await signedEntry(
      "week-bundle-directory-countersigned.json",
    );
    const rotated = [
      {
        name: "Example Countersigners Ltd",
        key_ids: ["ab".repeat(32), DIRECTORY_SIGNER_KEY_ID],
      },
    ];
    const result = await classifyCountersignatures(
      [entry],
      digest,
      [],
      rotated,
    );
    expect(result[0]).toMatchObject({ kind: "resolved" });
  });

  it("never resolves a countersignature from a witnesses.json document", async () => {
    const { entry, digest } = await signedEntry(
      "week-bundle-directory-countersigned.json",
    );
    const witnessesJson = {
      directory_version: "1",
      witnesses: [{ name: "A Witness", key_ids: [DIRECTORY_SIGNER_KEY_ID] }],
      countersigners: [
        { name: "A Countersigner", key_ids: [DIRECTORY_SIGNER_KEY_ID] },
      ],
    };
    const result = await classifyCountersignatures(
      [entry],
      digest,
      [],
      witnessesJson as never,
    );
    expect(result[0]).toMatchObject({ kind: "unresolved_signer" });
  });

  it("classifies a verified signer that is neither producer nor listed as unresolved_signer", async () => {
    const bundle = await derivedFixture(
      "week-bundle-unresolved-countersigned.json",
    );
    const digest = await bundleDigest(bundle);
    const result = await classifyCountersignatures(
      bundle.countersignatures as unknown[],
      digest,
      [],
      countersigners,
    );
    expect(result).toMatchObject([
      {
        kind: "unresolved_signer",
        statement: { recomputedAt: "2026-09-13T00:00:00Z" },
      },
    ]);
  });

  it("marks a present receipt as unverified and never lets it change the state", async () => {
    const { entry, digest } = await signedEntry(
      "week-bundle-directory-countersigned.json",
    );
    const result = await classifyCountersignatures(
      [{ ...entry, receipt: { receipt_b64: "AAAA", leaf_index: 0 } }],
      digest,
      [],
      countersigners,
    );
    expect(result[0]).toMatchObject({
      kind: "resolved",
      statement: { receipt: "unverified" },
    });
  });

  it("catches a result flipped after signing: the entry is invalid and its checks are not shown", async () => {
    const { entry, digest } = await signedEntry(
      "week-bundle-directory-countersigned.json",
    );
    const checks = (entry.statement.checks as Array<Obj>).map((check) =>
      check.result === "failed" ? { ...check, result: "established" } : check,
    );
    const flipped = { ...entry, statement: { ...entry.statement, checks } };
    expect(
      await classifyCountersignatures([flipped], digest, [], countersigners),
    ).toEqual([{ kind: "invalid" }]);
  });

  it("reports cose-sign1 and unimplemented types as unverified, never as a countersignature", async () => {
    const digest = await bundleDigest(fixture("week-bundle.json"));
    const result = await classifyCountersignatures(
      [
        { type: "cose-sign1", signature: "AAAA" },
        { type: "countersign/v2", anything: true },
      ],
      digest,
      [],
      countersigners,
    );
    expect(result).toEqual([
      { kind: "unverified", type: "cose-sign1", reason: "type" },
      { kind: "unverified", type: "countersign/v2", reason: "type" },
    ]);
  });

  it.each([
    ["a non-string type", (e: Entry) => ({ ...e, type: 7 as never })],
    [
      "a truncated key id",
      (e: Entry) => ({ ...e, signer: { ...e.signer, key_id: "511c34a1" } }),
    ],
    [
      "no signer id",
      (e: Entry) => ({ ...e, signer: { key_id: e.signer.key_id } }),
    ],
    [
      "an unknown result word",
      (e: Entry) => ({
        ...e,
        statement: {
          ...e.statement,
          checks: [{ name: "chain consistency", result: "pass" }],
        },
      }),
    ],
    [
      "empty checks",
      (e: Entry) => ({ ...e, statement: { ...e.statement, checks: [] } }),
    ],
    [
      "a repeated check name",
      (e: Entry) => ({
        ...e,
        statement: {
          ...e.statement,
          checks: [
            { name: "cadence", result: "established" },
            { name: "cadence", result: "failed" },
          ],
        },
      }),
    ],
    [
      "a non-UTC recomputed_at",
      (e: Entry) => ({
        ...e,
        statement: {
          ...e.statement,
          recomputed_at: "2026-09-12T00:00:00+02:00",
        },
      }),
    ],
    [
      "no scope",
      (e: Entry) => ({ ...e, statement: { ...e.statement, scope: undefined } }),
    ],
  ])("classifies an entry with %s as invalid", async (_name, edit) => {
    const { entry, digest } = await signedEntry(
      "week-bundle-directory-countersigned.json",
    );
    expect(
      await classifyCountersignatures(
        [edit(entry)],
        digest,
        [],
        countersigners,
      ),
    ).toEqual([{ kind: "invalid" }]);
  });

  it("fails every countersign/v1 entry when the bundle digest itself is uncomputable", async () => {
    const { entry } = await signedEntry(
      "week-bundle-directory-countersigned.json",
    );
    const result = await classifyCountersignatures(
      [entry],
      undefined,
      [],
      countersigners,
    );
    expect(result).toEqual([{ kind: "invalid" }]);
  });

  it("catches a countersignature over a tampered (wholesale-edited) bundle", async () => {
    const bundle = await derivedFixture(
      "week-bundle-directory-countersigned.json",
    );
    const originalDigest = await bundleDigest(bundle);
    const tampered: Record<string, unknown> = {
      ...bundle,
      root: `${(bundle.root as string).slice(0, -1)}0`,
    };
    const tamperedDigest = await bundleDigest(tampered);
    expect(tamperedDigest).not.toBe(originalDigest);
    const result = await classifyCountersignatures(
      tampered.countersignatures as unknown[],
      tamperedDigest,
      [],
      countersigners,
    );
    expect(result).toEqual([{ kind: "invalid" }]);
  });
});

type Obj = Record<string, unknown>;

// #791: the key that signed a Bundle's own records is a producer key, whether
// or not producer-key/v1 declares it.
describe("bundleProducerKeys", () => {
  const record = async (
    options: Parameters<typeof sealEvidenceBundle>[1] = {},
    extensions?: Record<string, unknown>,
  ) =>
    (
      await sealEvidenceBundle(
        {
          root: "deal",
          records: [{ capsule_id: "deal", key_id: TEST_KEYS.a }],
          ...(extensions === undefined ? {} : { extensions }),
        },
        options,
      )
    ).bundle;
  const countersigned = async (
    bundle: Record<string, unknown>,
    signer: "a" | "c",
  ) => {
    const identity = createEd25519Identity(
      new Uint8Array(32).fill(signer.charCodeAt(0)),
    );
    const unsigned = {
      type: "countersign/v1",
      signer: { id: "checker", key_id: TEST_KEYS[signer] },
      over: await bundleDigest(bundle),
      statement: {
        checks: [{ name: "chain consistency", result: "established" }],
        recomputed_at: "2026-09-15T00:00:00Z",
        scope: { ledger_id: "sealed-fixture-log", closure_depth: 2 },
      },
    };
    const signature = toHex(
      edSign(null, countersignV1SigningInput(unsigned), identity.privateKey),
    );
    return { ...bundle, countersignatures: [{ ...unsigned, signature }] };
  };
  const listing = [
    { name: "Checker Inc", key_ids: [TEST_KEYS.a, TEST_KEYS.c] },
  ];
  const stamps = async (bundle: Record<string, unknown>) =>
    (await pageModel(bundle, { countersigners: listing })).stamps.map(
      (s) => s.kind,
    );

  it("includes the key a record signature verifies under: its countersignature is verified, not independent", async () => {
    const bundle = await countersigned(await record(), "a");
    expect(declaredProducerKeys(bundle)).toEqual([]);
    expect(await bundleProducerKeys(bundle)).toEqual([TEST_KEYS.a]);
    const { stamps: drawn, page } = await pageModel(bundle, {
      countersigners: listing,
    });
    expect(drawn.map((s) => s.kind)).toEqual(["not_independent"]);
    expect(page.checkLists.page).toContain("countersignatures");
  });

  it("never takes a key_id whose signature does not verify", async () => {
    for (const options of [
      { unsigned: ["deal"] },
      { signWith: { deal: "b" } },
    ] as const) {
      const bundle = await countersigned(await record(options), "a");
      expect(await bundleProducerKeys(bundle)).toEqual([]);
      expect(await stamps(bundle)).toEqual(["resolved"]);
    }
  });

  it("adds the key it verified, not one the caller writes in meanwhile", async () => {
    const bundle = structuredClone(await record());
    const reading = bundleProducerKeys(bundle);
    (bundle.records as Record<string, unknown>[])[0]!.key_id = TEST_KEYS.c;
    expect(await reading).toEqual([TEST_KEYS.a]);
  });

  it("does not mark another key's countersignature not_independent (#929)", async () => {
    const bundle = await countersigned(await record(), "c");
    expect(await stamps(bundle)).toEqual(["resolved"]);
    const unlisted = await pageModel(bundle, {});
    expect(unlisted.stamps.map((s) => s.kind)).toEqual(["unresolved_signer"]);
  });

  it("an ML-DSA producer's record key adds nothing; its declared Ed25519 countersigning key does (#1062)", async () => {
    // A countersign/v1 signer is always Ed25519, so an ML-DSA producer
    // declares the Ed25519 key it countersigns with, never its ML-DSA key.
    const corpus = JSON.parse(
      readFileSync(
        resolve(
          import.meta.dirname,
          "..",
          "..",
          "vectors",
          "pq-mldsa",
          "record",
          "vectors.json",
        ),
        "utf8",
      ),
    ) as { cases: Array<{ name: string; record: Record<string, unknown> }> };
    const mldsa = corpus.cases.find(
      (c) => c.name === "mldsa65-kid-sha256-keyid-sha256-signer",
    )!.record;
    const withMLDSARecord = (bundle: Record<string, unknown>) => ({
      ...bundle,
      records: [mldsa],
    });
    const classify = async (bundle: Record<string, unknown>) =>
      (
        await classifyCountersignatures(
          bundle.countersignatures as unknown[],
          await bundleDigest(bundle),
          await bundleProducerKeys(bundle),
          undefined,
        )
      ).map((s) => s.kind);

    const undeclared = withMLDSARecord(await record());
    expect(await bundleProducerKeys(undeclared)).toEqual([]);
    expect(await classify(await countersigned(undeclared, "c"))).toEqual([
      "unresolved_signer",
    ]);

    const declared = withMLDSARecord(
      await record({}, { "producer-key/v1": { public_key: TEST_KEYS.c } }),
    );
    expect(await bundleProducerKeys(declared)).toEqual([TEST_KEYS.c]);
    expect(await classify(await countersigned(declared, "c"))).toEqual([
      "not_independent",
    ]);
    expect(await classify(await countersigned(declared, "a"))).toEqual([
      "unresolved_signer",
    ]);
  });

  it("is the union with a declared key, and ignores a malformed declaration", async () => {
    const declared = await record(
      {},
      { "producer-key/v1": { public_key: TEST_KEYS.c } },
    );
    expect(await bundleProducerKeys(declared)).toEqual([
      TEST_KEYS.c,
      TEST_KEYS.a,
    ]);
    expect(await stamps(await countersigned(declared, "c"))).toEqual([
      "not_independent",
    ]);
    expect(await stamps(await countersigned(declared, "a"))).toEqual([
      "not_independent",
    ]);
    const malformed = await record(
      {},
      { "producer-key/v1": { public_key: 7 } },
    );
    expect(await stamps(await countersigned(malformed, "a"))).toEqual([
      "not_independent",
    ]);
  });
});
