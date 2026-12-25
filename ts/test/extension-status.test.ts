import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  EXTENSION_NOT_INTERPRETED,
  EXTENSION_NOT_INTERPRETED_NOT_COVERED,
  extensionRows,
  verifyBundle,
  type BundleVerificationResult,
  type ExtensionInterpreterId,
  type VerificationPageModel,
} from "../src/browser.js";
import { derivedFixture } from "./helpers/derived-fixtures.js";
import { pageModel } from "./helpers/page-model.js";
import { sealEvidenceBundle } from "./helpers/sealed-bundle.js";

type Obj = Record<string, unknown>;

const json = (...path: string[]): Obj =>
  JSON.parse(readFileSync(resolve(process.cwd(), ...path), "utf8")) as Obj;
const weekBundle = (): Obj => json("test", "testdata", "week-bundle.json");
const composedAgree = (): Obj =>
  (
    json("..", "vectors", "bundle", "composed", "vectors.json").cases as {
      id: string;
      container: Obj;
    }[]
  ).find((c) => c.id === "agree")!.container;

const withExtensions = (bundle: Obj, extensions: Obj): Obj => ({
  ...bundle,
  extensions: {
    ...((bundle.extensions as Obj | undefined) ?? {}),
    ...extensions,
  },
});

interface Row {
  id: string;
  integrity: string;
  semantics: "interpreted" | "uninterpreted";
  cells: string[];
}

// The interpreters a page runs whatever its module: the presentation header
// and the countersignature stamp. A module adds its own only when it draws
// (capsule-viewer, which draws the page, passes the set it ran).
const CORE: ReadonlySet<ExtensionInterpreterId> = new Set([
  "presentation-header",
  "countersignature-stamp",
]);

// The verification page's extension rows, as the page's table states them:
// the id, the integrity cell and the semantics line.
async function render(
  bundle: unknown,
  applied: ReadonlySet<ExtensionInterpreterId> = CORE,
): Promise<{ page: VerificationPageModel; rows: Row[] }> {
  const { page } = await pageModel(bundle, { applied });
  const rows = page.extensions.map(
    (row): Row => ({
      id: row.id,
      integrity: row.integrity,
      semantics:
        row.interpreter === undefined ? "uninterpreted" : "interpreted",
      cells: [row.id, row.integrity, row.semantics],
    }),
  );
  return { page, rows };
}

const verdicts = (result: BundleVerificationResult) => ({
  graphClosure: result.graphClosure,
  intervalCoverage: result.intervalCoverage,
  perRecordMembership: result.perRecordMembership,
  disclosures: result.disclosures,
  capsules: Object.fromEntries(
    Object.entries(result.capsuleResults).map(([id, r]) => [id, r.ok]),
  ),
});

describe("extension interpretation status", () => {
  it("the user-facing wording is exact", () => {
    expect(EXTENSION_NOT_INTERPRETED).toBe(
      "Covered by the file's fingerprint; not interpreted by this page's checks",
    );
  });

  it("an interpreted extension says the page reads it, with integrity in its own cell and its interpreter as a data attribute", async () => {
    const bundle = await derivedFixture("week-bundle-presentation.json");
    const verified = await verifyBundle(bundle);
    expect(verified.extensions).toEqual([
      {
        kind: "presentation/v1",
        status: "interpreted",
        interpreter: "presentation-header",
        integrityCovered: true,
      },
    ]);
    const { rows } = await render(bundle);
    expect(rows).toEqual([
      {
        id: "presentation/v1",
        integrity: "covered",
        semantics: "interpreted",
        cells: [
          "presentation/v1",
          "covered",
          "Read by this page itself; covered by the file's fingerprint",
        ],
      },
    ]);
    const { page } = await render(bundle);
    expect(page.extensions[0]?.interpreter).toBe("presentation-header");
  });

  it("an unknown x- extension is covered but uninterpreted, in exactly those words, and changes no verdict", async () => {
    const plain = weekBundle();
    const bundle = withExtensions(plain, {
      "x-acme-risk-score/v1": { score: 99, verdict: "approved" },
    });
    const verified = await verifyBundle(bundle);
    expect(verified.extensions).toEqual([
      {
        kind: "x-acme-risk-score/v1",
        status: "uninterpreted",
        integrityCovered: true,
      },
    ]);
    expect(verdicts(verified)).toEqual(verdicts(await verifyBundle(plain)));
    const { page, rows } = await render(bundle);
    expect(rows).toEqual([
      {
        id: "x-acme-risk-score/v1",
        integrity: "covered",
        semantics: "uninterpreted",
        cells: [
          "x-acme-risk-score/v1",
          "covered",
          "Covered by the file's fingerprint; not interpreted by this page's checks",
        ],
      },
    ]);
    // The block's own words never reach the page.
    expect(JSON.stringify(page)).not.toContain("approved");
    // Nothing else on the page moves: the extension rows are the only
    // addition, apart from the bundle digest the new block changes.
    const before = await render(plain);
    expect(
      JSON.stringify({ ...page, extensions: [] }).replaceAll(
        verified.bundleDigest!,
        (await verifyBundle(plain)).bundleDigest!,
      ),
    ).toBe(JSON.stringify(before.page));
  }, 30_000); // over vitest's 5 s default on a loaded machine

  it("composed/v1 and an unknown kind render two rows, both covered; on a refused bundle composed/v1 is not interpreted (its section did not render)", async () => {
    const bundle = withExtensions(composedAgree(), { "x-unknown/v1": {} });
    const { rows } = await render(bundle);
    expect(rows.map((row) => row.cells)).toEqual([
      ["composed/v1", "covered", EXTENSION_NOT_INTERPRETED],
      ["x-unknown/v1", "covered", EXTENSION_NOT_INTERPRETED],
    ]);
  });

  it("a block the bundle digest cannot cover is reported not covered, and never as integrity verified", async () => {
    // A non-integer number has no canonical form under the integer-only JCS
    // profile, so the bundle digest is uncomputable and covers nothing.
    const bundle = withExtensions(weekBundle(), { "x-float/v1": { n: 1.5 } });
    const verified = await verifyBundle(bundle);
    expect(verified.bundleDigest).toBeUndefined();
    expect(verified.extensions).toEqual([
      { kind: "x-float/v1", status: "uninterpreted", integrityCovered: false },
    ]);
    const { rows } = await render(bundle);
    expect(rows.map((row) => row.cells)).toEqual([
      ["x-float/v1", "not covered", EXTENSION_NOT_INTERPRETED_NOT_COVERED],
    ]);
    expect(JSON.stringify(rows)).not.toMatch(/verified/iu);
  });

  it("an interpretable block whose module did not render is shown as not interpreted", async () => {
    // The core ships no contract-report module, so on the core page the
    // block's meaning was not applied here.
    const bundle = withExtensions(weekBundle(), { "contract-report/v1": {} });
    const verified = await verifyBundle(bundle);
    expect(verified.extensions).toEqual([
      {
        kind: "contract-report/v1",
        status: "interpreted",
        interpreter: "contract-report",
        integrityCovered: true,
      },
    ]);
    const { rows } = await render(bundle);
    expect(rows.map((row) => row.cells)).toEqual([
      ["contract-report/v1", "covered", EXTENSION_NOT_INTERPRETED],
    ]);
  });

  it("a block its interpreter's reader ignores is uninterpreted", async () => {
    const verified = await verifyBundle(
      withExtensions(weekBundle(), {
        "contract-report/v1": { enabled: true },
        "presentation/v1": { badge: "VERIFIED" },
        "producer-key/v1": { public_key: "ABC" },
      }),
    );
    expect(verified.extensions.map((e) => [e.kind, e.status])).toEqual([
      ["contract-report/v1", "uninterpreted"],
      ["presentation/v1", "uninterpreted"],
      ["producer-key/v1", "uninterpreted"],
    ]);
  });

  it("the removed aliases outcome-report/v1 and eu-ai-act-compliance/v1 have no interpreter (REGISTRY.md section 14)", async () => {
    const verified = await verifyBundle(
      withExtensions(weekBundle(), {
        "eu-ai-act-compliance/v1": { enabled: true },
        "outcome-report/v1": { enabled: true },
      }),
    );
    expect(verified.extensions).toEqual([
      {
        kind: "eu-ai-act-compliance/v1",
        status: "uninterpreted",
        integrityCovered: true,
      },
      {
        kind: "outcome-report/v1",
        status: "uninterpreted",
        integrityCovered: true,
      },
    ]);
  });

  it("contract-report/v1 is interpreted by the contract-report module only when the block is a closed empty object", async () => {
    const statuses = async (block: unknown) =>
      (
        await verifyBundle(
          withExtensions(weekBundle(), { "contract-report/v1": block }),
        )
      ).extensions;
    expect(await statuses({})).toEqual([
      {
        kind: "contract-report/v1",
        status: "interpreted",
        interpreter: "contract-report",
        integrityCovered: true,
      },
    ]);
    for (const declined of [{ enabled: true }, [], null, "yes"])
      expect(await statuses(declined)).toEqual([
        {
          kind: "contract-report/v1",
          status: "uninterpreted",
          integrityCovered: true,
        },
      ]);
  }, 30_000); // over vitest's 5 s default on a loaded machine

  it("the core page lists an engaged contract-report/v1 block as not interpreted: it has no contract-report module", async () => {
    // A Result page that runs the Result reader reads neither report block.
    const { bundle } = await sealEvidenceBundle(
      withExtensions(json("test", "testdata", "outcome-report-bundle.json"), {
        "contract-report/v1": {},
      }),
    );
    expect((await verifyBundle(bundle)).extensions).toContainEqual({
      kind: "contract-report/v1",
      status: "interpreted",
      interpreter: "contract-report",
      integrityCovered: true,
    });
    const { rows } = await render(bundle, new Set([...CORE, "result-root"]));
    expect(rows.map((row) => row.cells)).toEqual([
      ["contract-report/v1", "covered", EXTENSION_NOT_INTERPRETED],
      ["outcome-report/v1", "covered", EXTENSION_NOT_INTERPRETED],
    ]);
  }, 30_000); // over vitest's 5 s default on a loaded machine

  it("extensionRows: a runtime whose contract-report module ran lists the block as shown by it", () => {
    expect(
      extensionRows(
        [
          {
            kind: "contract-report/v1",
            status: "interpreted",
            interpreter: "contract-report",
            integrityCovered: true,
          },
        ],
        new Set(["result-root", "contract-report"]),
      ),
    ).toEqual([
      {
        id: "contract-report/v1",
        integrity: "covered",
        interpreter: "contract-report",
        semantics:
          "Shown by the page's module; covered by the file's fingerprint",
      },
    ]);
  });

  it("extensionRows: without an applied set the verifier's status stands", () => {
    expect(
      extensionRows([
        {
          kind: "evidencebook/payloads",
          status: "interpreted",
          interpreter: "result-root",
          integrityCovered: true,
        },
        { kind: "x-a", status: "uninterpreted", integrityCovered: true },
      ]),
    ).toEqual([
      {
        id: "evidencebook/payloads",
        integrity: "covered",
        interpreter: "result-root",
        semantics:
          "Shown by the page's module; covered by the file's fingerprint",
      },
      { id: "x-a", integrity: "covered", semantics: EXTENSION_NOT_INTERPRETED },
    ]);
  });

  it("a bundle with no extensions has no extension rows", async () => {
    const { page } = await render(weekBundle());
    expect(page.extensions).toEqual([]);
  });
});
