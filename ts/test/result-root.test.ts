import { readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { bundleDigest, verifyBundle } from "../src/bundle.js";
import { EvidenceGraphError } from "../src/evidence-graph.js";
import {
  buildResultRoot,
  REASON_KINDS,
  subjectBundleBinding,
  type SubjectBundleBinding,
  carriedCapsuleCommitment,
  type CitedRecord,
  CLAIM_REQUIRED,
  counterpartyLinks,
  deriveCloseState,
  recomputeCounts,
  resolveCarriedInput,
  DISCLOSED_STATUSES,
  EVIDENCE_STATUSES,
  EXTENSION_PREFIX,
  GRADES,
  isResultRoot,
  PROOF_KINDS,
  RECONCILE_TALLY_KEYS,
  RESULT_MEMBERS,
  RESULT_VERSION,
  STATES_OF_RECORD,
  SUFFICIENCIES,
  TIERS,
  UNVERIFIED_KEY_LABEL,
  validateEvidenceResult,
  VERDICTS,
  type ResultClaim,
} from "../src/result-root.js";
import {
  claimsCitedCase,
  reportSealedDay,
  reportState,
} from "../src/outcome-report.js";
import { JcsFloatError, jsonDigest, sha256Hex } from "../src/json.js";
import { computeCapsuleId } from "../src/verify.js";
import { sealEvidenceBundle, TEST_KEYS } from "./helpers/sealed-bundle.js";

type Obj = Record<string, unknown>;

function fixture(name: string): Obj {
  return JSON.parse(
    readFileSync(resolve(process.cwd(), "test", "testdata", name), "utf8"),
  ) as Obj;
}

/** The alias-form Result document inside the readable fixture. */
function resultOf(source: Obj): Obj {
  return ((source.disclosures as Obj).result as Obj).agent_input as Obj;
}

/** The book-form root's disclosed record header, by alias or sealed id. */
function bookHeaderOf(source: Obj, id: string): Obj {
  return ((source.disclosures as Obj)[id] as Obj).agent_input as Obj;
}

const ABSENT_ID =
  "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
/**
 * The fixture's two signer keys: the airline book's Close and the peer's
 * (local `key_id`, the raw Ed25519 public key). The seal helper attaches a
 * real Producer Envelope under each, so both verify.
 */
const KEY_A = TEST_KEYS.a;
const KEY_B = TEST_KEYS.b;

describe("buildResultRoot", () => {
  it("reads coverage, buckets and every claim's axes from the root Result, and resolves cited records", async () => {
    const { bundle, ids } = await sealEvidenceBundle(
      fixture("result-root-bundle.json"),
    );
    expect(await isResultRoot(bundle)).toBe(true);
    const result = await buildResultRoot(bundle);
    expect(result.capsuleId).toBe(ids["result"]);
    expect(result.member).toBe("agent_input");
    expect(result.coverage).toEqual({
      evaluatedPopulation: 3,
      excludedNotApplicable: 1,
      unknownCount: 0,
    });
    expect(result.buckets).toEqual({
      met: ["claim-1"],
      notMet: ["claim-2"],
      notEvaluable: ["claim-3"],
    });
    expect(result.claims.map((claim) => claim.id)).toEqual([
      "claim-1",
      "claim-2",
      "claim-3",
    ]);
    const first = result.claims[0]!;
    expect(first).toMatchObject({
      type: "requirement",
      recognized: true,
      tier: "recomputed",
      grade: "witnessed",
      sufficiency: "SATISFIED",
      verdict: "met",
      support: "supported",
      missing: [],
    });
    expect(first.evidence.map((ref) => ref.digest)).toEqual([
      ids["day-1"],
      ids["day-2"],
    ]);
    expect(first.evidence.every((ref) => ref.resolved)).toBe(true);
    expect(first.proofs).toEqual([
      {
        kind: "inclusion_proof",
        digest:
          "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      },
    ]);
    expect(result.claims[2]!.presentation).toMatchObject({
      kind: "analysis",
      status: "WITHHELD",
    });
    // Drill-down records: the two daily reports and the case the claims
    // cite, plus the act the first daily report cites in turn.
    expect([...result.records.keys()].sort()).toEqual(
      [ids["day-1"], ids["day-2"], ids["case-1"], ids["act-1"]].sort(),
    );
    const day = result.records.get(ids["day-1"]!)!;
    expect(day.agentInput.state).toBe("disclosed");
    expect(day.cites).toEqual([ids["act-1"]]);
    expect(day.actionTime).toBe("2026-09-14T23:59:00Z");
    expect(day.logCoordinates).toBeDefined();
    const act = result.records.get(ids["act-1"]!)!;
    expect(act.agentOutput.state).toBe("disclosed");
    expect(act.agentOutput.payload).toEqual({
      reply: "your flight is now on the fourteenth",
    });
  });

  it("(a) rejects a root that is not a Result v0", async () => {
    const week = fixture("week-bundle.json");
    expect(await isResultRoot(week)).toBe(false);
    await expect(buildResultRoot(week)).rejects.toThrow(EvidenceGraphError);
    await expect(buildResultRoot(week)).rejects.toThrow(
      /root is not a Result v0/u,
    );
    const { bundle: rows } = await sealEvidenceBundle(
      fixture("report-rows-bundle.json"),
    );
    expect(await isResultRoot(rows)).toBe(false);
    await expect(buildResultRoot(rows)).rejects.toThrow(EvidenceGraphError);
  });

  it("(a) rejects a root that names itself a Result v0 but is not one, naming the finding", async () => {
    const source = fixture("result-root-bundle.json");
    const result = resultOf(source);
    (result.claims as Obj[])[2]!.verdict = "met"; // under GAP sufficiency
    const { bundle } = await sealEvidenceBundle(source);
    expect(await isResultRoot(bundle)).toBe(true);
    await expect(buildResultRoot(bundle)).rejects.toThrow(
      /claims\[2\]\.verdict: met is not a verdict under sufficiency GAP/u,
    );
  });

  it("(a) rejects a bucket entry that names no claim with that verdict, and a duplicate claim id", async () => {
    const withBadBucket = fixture("result-root-bundle.json");
    ((resultOf(withBadBucket).aggregate as Obj).buckets as Obj).met = [
      "claim-2",
    ];
    await expect(
      buildResultRoot((await sealEvidenceBundle(withBadBucket)).bundle),
    ).rejects.toThrow(
      /buckets\.met: claim-2 is not a claim with that verdict/u,
    );

    const withDuplicate = fixture("result-root-bundle.json");
    (resultOf(withDuplicate).claims as Obj[])[1]!.id = "claim-1";
    await expect(
      buildResultRoot((await sealEvidenceBundle(withDuplicate)).bundle),
    ).rejects.toThrow(/duplicate claim-1/u);
  });

  it("(b) marks a claim whose cited id is not in the bundle as unsupported, never met, never dropped", async () => {
    const source = fixture("result-root-bundle.json");
    const claims = resultOf(source).claims as Obj[];
    ((claims[0]!.evidence as Obj[])[1] as Obj).digest = ABSENT_ID;
    const { bundle, ids } = await sealEvidenceBundle(source);
    const result = await buildResultRoot(bundle);
    expect(result.claims).toHaveLength(3);
    const first = result.claims[0]!;
    expect(first.support).toBe("unsupported");
    expect(first.missing).toEqual([ABSENT_ID]);
    expect(first.evidence).toEqual([
      { digest: ids["day-1"], resolved: true },
      { digest: ABSENT_ID, resolved: false },
    ]);
    // the stated verdict is carried, the support state says it is not to be shown
    expect(first.verdict).toBe("met");
    expect(result.claims[1]!.support).toBe("supported");
    expect(result.records.has(ABSENT_ID)).toBe(false);
  });

  it("(b) marks a claim that cites no evidence at all as unsupported", async () => {
    const source = fixture("result-root-bundle.json");
    (resultOf(source).claims as Obj[])[1]!.evidence = [];
    const result = await buildResultRoot(
      (await sealEvidenceBundle(source)).bundle,
    );
    expect(result.claims[1]).toMatchObject({
      support: "unsupported",
      missing: [],
    });
  });

  it("(c) a tampered claim in the root fails bundle verification and is no longer a disclosed Result", async () => {
    const { bundle, ids } = await sealEvidenceBundle(
      fixture("result-root-bundle.json"),
    );
    const disclosures = bundle.disclosures as Record<string, Obj>;
    const original = disclosures[ids["result"]!]!.agent_input as Obj;
    const tampered = structuredClone(original);
    (tampered.claims as Obj[])[1]!.verdict = "met"; // legal shape, wrong bytes
    ((tampered.aggregate as Obj).buckets as Obj) = {
      met: ["claim-1", "claim-2"],
      not_met: [],
      not_evaluable: ["claim-3"],
    };
    const forged = {
      ...bundle,
      disclosures: {
        ...disclosures,
        [ids["result"]!]: { agent_input: tampered },
      },
    };
    const verification = await verifyBundle(forged);
    const rootDisclosure = verification.disclosures.find(
      (entry) => entry.capsuleId === ids["result"],
    );
    expect(rootDisclosure).toBeDefined();
    expect(rootDisclosure!.status).not.toBe("disclosure_match");
    // the payload no longer hashes to the committed digest, so no Result is disclosed at the root
    expect(await isResultRoot(forged)).toBe(false);
    await expect(buildResultRoot(forged)).rejects.toThrow(EvidenceGraphError);
    // and the untampered bundle still verifies its root disclosure
    const clean = await verifyBundle(bundle);
    expect(
      clean.disclosures.find((entry) => entry.capsuleId === ids["result"])!
        .status,
    ).toBe("disclosure_match");
  });

  it("carries an unknown claim type as unrecognized, with its axes, never dropped", async () => {
    const source = fixture("result-root-bundle.json");
    const claims = resultOf(source).claims as Obj[];
    claims[2]!.type = "adjudication";
    claims[1]!.type = 7;
    const result = await buildResultRoot(
      (await sealEvidenceBundle(source)).bundle,
    );
    expect(result.claims).toHaveLength(3);
    expect(result.claims[0]).toMatchObject({
      type: "requirement",
      recognized: true,
    });
    expect(result.claims[1]).toMatchObject({
      type: "7",
      recognized: false,
      failed: false,
      verdict: "not_met",
    });
    expect(result.claims[2]).toMatchObject({
      type: "adjudication",
      recognized: false,
      sufficiency: "GAP",
      tier: "recomputed",
      grade: "countersigned",
    });
  });

  it("reads a reconcile claim's body and recognizes it; a malformed body stays unrecognized and fails", async () => {
    // reconcile-2's body from the reconcile positive vector: insufficient 3, so GAP
    const vector = JSON.parse(
      readFileSync(
        new URL(
          "../../vectors/evidence-result/pos-example-org-reconcile-result.json",
          import.meta.url,
        ),
        "utf8",
      ),
    ) as { claims: Obj[] };
    const body = vector.claims.find((claim) => claim.id === "reconcile-2")!
      .reconcile as Obj;
    const source = fixture("result-root-bundle.json");
    const claims = resultOf(source).claims as Obj[];
    claims[2]!.type = "reconcile";
    claims[2]!.reconcile = body;
    claims[1]!.type = "reconcile";
    const tallies = { ...(body.tallies as Obj) };
    delete tallies.unresolved;
    claims[1]!.reconcile = { ...body, tallies };
    const result = await buildResultRoot(
      (await sealEvidenceBundle(source)).bundle,
    );
    expect(result.claims[2]).toMatchObject({
      type: "reconcile",
      recognized: true,
      sufficiency: "GAP",
      reconcile: {
        joinKey: "reservation_id",
        peer: "example-org-sor",
        period: {
          start: "2026-09-01T00:00:00Z",
          end: "2026-10-01T00:00:00Z",
        },
        tallies: {
          matched: 380,
          a_only: 0,
          b_only: 0,
          conflicting: 0,
          insufficient: 3,
          unresolved: 0,
        },
        stateOfRecord: "B",
      },
    });
    // a tally missing: the row is kept, unrecognized, with no body, and fails
    expect(result.claims[1]).toMatchObject({
      type: "reconcile",
      recognized: false,
      failed: true,
    });
    expect(result.claims[1]!.reconcile).toBeUndefined();
  });

  describe("a reconcile claim's sufficiency is the one its tallies give (spec section 4.1)", () => {
    const DIR = new URL("../../vectors/evidence-result/", import.meta.url);
    const load = (name: string) =>
      JSON.parse(readFileSync(new URL(`${name}.json`, DIR), "utf8")) as Obj;
    const talliesOf = (claim: Obj) => (claim.reconcile as Obj).tallies as Obj;
    /** The bundle fixture with the vector's reconcile-1 as its third claim. */
    async function withReconcile(vector: Obj, later = false) {
      const source = fixture("result-root-bundle.json");
      const document = resultOf(source);
      const { type, sufficiency, verdict, reconcile } = (
        vector.claims as Obj[]
      )[1]!;
      Object.assign((document.claims as Obj[])[2]!, {
        ...(type === undefined ? {} : { type }),
        sufficiency,
        verdict,
        ...(reconcile === undefined ? {} : { reconcile }),
        ...(later ? { applies_from: "9999-01-01" } : {}),
      });
      const aggregate = document.aggregate as Obj;
      const claims = document.claims as Obj[];
      const standing = later ? claims.slice(0, 2) : claims;
      aggregate.buckets = Object.fromEntries(
        ["met", "not_met", "not_evaluable"].map((bucket) => [
          bucket,
          standing.filter((c) => c.verdict === bucket).map((c) => c.id),
        ]),
      );
      Object.assign(aggregate.coverage as Obj, {
        evaluated_population: standing.length,
        unknown_count: standing.filter((c) => c.sufficiency === "UNKNOWN")
          .length,
        ...(later ? { not_yet_in_force: 1 } : {}),
      });
      return buildResultRoot((await sealEvidenceBundle(source)).bundle);
    }

    const negatives = readdirSync(DIR)
      .filter((name) => name.startsWith("neg-reconcile-sufficiency-"))
      .map((name) => name.slice(0, -".json".length));

    it("has a vector for each wrong pairing", () => {
      expect(negatives).toHaveLength(9);
    });

    it.each(negatives)("%s fails the claim", async (name) => {
      const [derived, asserted] = name
        .slice("neg-reconcile-sufficiency-".length)
        .toUpperCase()
        .split("-AS-");
      const result = await withReconcile(load(name));
      expect(result.claims[2]).toMatchObject({
        recognized: true,
        failed: true,
        failedOn: "sufficiency",
        failure: `sufficiency mismatch: asserted ${asserted}, the claim's tallies give ${derived}`,
      });
      expect(result.bucketCounts.failed).toBe(1);
      expect(result.coverage.evaluatedPopulation).toBe(3);
      // the producer's bucket still lists it, so its count no longer matches
      expect(result.countMismatches.map((m) => m.field)).toContain(
        asserted === "SATISFIED" ? "buckets.not_met" : "buckets.not_evaluable",
      );
      // a failed claim's stated UNKNOWN is not counted as an unknown
      const unknown = result.countMismatches.filter(
        (m) => m.field === "unknown_count",
      );
      expect(unknown).toEqual(
        asserted === "UNKNOWN"
          ? [{ field: "unknown_count", stated: 1, recomputed: 0 }]
          : [],
      );
    });

    it.each([
      "pos-example-org-reconcile-result",
      "pos-example-org-reconcile-unresolved-result",
    ])("%s stands", async (name) => {
      const result = await withReconcile(load(name));
      expect(result.claims[2]).toMatchObject({
        recognized: true,
        failed: false,
      });
      expect(result.countMismatches).toEqual([]);
    });

    it.each<[string, (claim: Obj) => void]>([
      ["a missing tally", (c) => delete talliesOf(c).unresolved],
      ["a string tally", (c) => (talliesOf(c).insufficient = "0")],
      ["a negative tally", (c) => (talliesOf(c).insufficient = -1)],
      ["no tallies", (c) => delete (c.reconcile as Obj).tallies],
      ["no body", (c) => delete c.reconcile],
    ])("%s fails the claim: it cannot be checked", async (_, edit) => {
      const vector = load("neg-reconcile-sufficiency-gap-as-satisfied");
      const claim = (vector.claims as Obj[])[1]!;
      claim.verdict = "met";
      edit(claim);
      const result = await withReconcile(vector);
      expect(result.claims[2]).toMatchObject({
        type: "reconcile",
        recognized: false,
        failed: true,
        failedOn: "sufficiency",
        failure:
          "tallies cannot be read: the claim's reconcile body is absent or malformed",
      });
      expect(result.claims[2]!.reconcile).toBeUndefined();
      expect(result.bucketCounts).toMatchObject({ met: 1, failed: 1 });
      expect(result.countMismatches).toContainEqual({
        field: "buckets.met",
        stated: 2,
        recomputed: 1,
      });
    });

    it("a fractional tally cannot be sealed: no canonical form holds one", async () => {
      const vector = load("pos-example-org-reconcile-result");
      talliesOf((vector.claims as Obj[])[1]!).unresolved = 0.5;
      await expect(withReconcile(vector)).rejects.toThrow(JcsFloatError);
    });

    it.each(["requirement", undefined])(
      "a reconcile body on a claim of type %s fails it, consistent or not",
      async (type) => {
        const vector = load("neg-reconcile-sufficiency-gap-as-satisfied");
        const claim = (vector.claims as Obj[])[1]!;
        claim.verdict = "met";
        if (type === undefined) delete claim.type;
        else claim.type = type;
        const result = await withReconcile(vector);
        expect(result.claims[2]).toMatchObject({
          failed: true,
          failedOn: "sufficiency",
          failure: `a ${type ?? "requirement"} claim carries a reconcile body, which only a reconcile claim has`,
        });
        expect(result.bucketCounts).toMatchObject({ met: 1, failed: 1 });
      },
    );

    it("reports the first rule that fails the claim", async () => {
      // a calibration claim that cites no summary, carrying both other bodies
      const vector = load("neg-reconcile-sufficiency-gap-as-satisfied");
      const source = fixture("result-root-bundle.json");
      const claim = (resultOf(source).claims as Obj[])[2]!;
      Object.assign(claim, {
        type: "calibration",
        reconcile: (vector.claims as Obj[])[1]!.reconcile,
        close: {},
      });
      const failedOn = async () =>
        (await buildResultRoot((await sealEvidenceBundle(source)).bundle))
          .claims[2]!.failedOn;
      expect(await failedOn()).toBe("calibration");
      claim.type = "requirement";
      expect(await failedOn()).toBe("sufficiency");
      delete claim.reconcile;
      expect(await failedOn()).toBe("close_state");
    });

    it.each<[string, (tallies: Obj) => void, boolean]>([
      ["wrong tallies", () => undefined, true],
      ["unreadable tallies", (t) => delete t.unresolved, true],
      [
        "agreeing tallies",
        (t) => Object.assign(t, { insufficient: 0, unresolved: 0 }),
        false,
      ],
    ])(
      "a claim of an unknown type is judged by its reconcile body: %s",
      async (_, edit, failed) => {
        const vector = load("neg-reconcile-sufficiency-gap-as-satisfied");
        const claim = (vector.claims as Obj[])[1]!;
        claim.type = "reconcilation";
        edit(talliesOf(claim));
        const result = await withReconcile(vector);
        expect(result.claims[2]).toMatchObject({
          type: "reconcilation",
          recognized: false,
          failed,
          ...(failed ? { failedOn: "sufficiency" } : {}),
        });
        expect(result.claims[2]!.reconcile).toBeUndefined();
        expect(result.bucketCounts.failed).toBe(failed ? 1 : 0);
      },
    );

    it("a later claim is held to its tallies, and stays out of the population and verdict counts", async () => {
      const result = await withReconcile(
        load("neg-reconcile-sufficiency-gap-as-satisfied"),
        true,
      );
      expect(result.claims[2]).toMatchObject({
        later: true,
        failed: true,
        failedOn: "sufficiency",
      });
      expect(result.bucketCounts.failed).toBe(1);
      expect(result.coverage.evaluatedPopulation).toBe(2);
      expect(result.coverage.notYetInForce).toBe(1);
      expect(result.countMismatches).toEqual([]);
    });
  });

  it("recognizes a calibration claim, which carries no body (spec section 4.1)", async () => {
    const source = fixture("result-root-bundle.json");
    const claims = resultOf(source).claims as Obj[];
    claims[2]!.type = "calibration";
    const result = await buildResultRoot(
      (await sealEvidenceBundle(source)).bundle,
    );
    expect(result.claims[2]).toMatchObject({
      type: "calibration",
      recognized: true,
    });
    expect(result.claims[2]!.close).toBeUndefined();
    expect(result.claims[2]!.reconcile).toBeUndefined();
  });

  it("accepts a Result carried in the root's agent_output member", async () => {
    const source = fixture("result-root-bundle.json");
    const disclosures = source.disclosures as Record<string, Obj>;
    disclosures.result = { agent_output: disclosures.result!.agent_input };
    const { bundle } = await sealEvidenceBundle(source);
    const result = await buildResultRoot(bundle);
    expect(result.member).toBe("agent_output");
    expect(result.claims).toHaveLength(3);
  });

  describe("book form: the root member is an evidence_result record header", () => {
    // test/testdata/result-root-book-bundle.json is the same Result sealed
    // into an evidence book: disclosures[root].agent_input is the record
    // header evidencebook.Book.Bundle discloses (HeaderMember), record_type
    // evidence_result, links citing the daily reports, statement = the
    // document verbatim. The cited records are the payload fixture's own.
    it("renders as a Result root, headline and coverage equal to the payload form of the same Result", async () => {
      const { bundle, ids } = await sealEvidenceBundle(
        fixture("result-root-book-bundle.json"),
      );
      expect(await isResultRoot(bundle)).toBe(true);
      const book = await buildResultRoot(bundle);
      expect(book.capsuleId).toBe(ids["result"]);
      expect(book.member).toBe("agent_input");
      expect(book.form).toBe("book");

      const sealedPayload = await sealEvidenceBundle(
        fixture("result-root-bundle.json"),
      );
      const payload = await buildResultRoot(sealedPayload.bundle);
      expect(payload.form).toBe("payload");
      expect(book.generatedAt).toBe(payload.generatedAt);
      expect(book.coverage).toEqual(payload.coverage);
      expect(book.buckets).toEqual(payload.buckets);
      // the same records seal to the same ids in both fixtures, so every
      // claim -- axes, support, cited digests, carrier -- is equal too
      expect(book.claims).toEqual(payload.claims);
      expect([...book.records.keys()].sort()).toEqual(
        [...payload.records.keys()].sort(),
      );
      // and the sealed statement is byte-for-byte the sealed payload-form document
      expect(bookHeaderOf(bundle, ids["result"]!).statement).toEqual(
        (sealedPayload.bundle.disclosures as Record<string, Obj>)[
          sealedPayload.ids["result"]!
        ]!.agent_input,
      );
    });

    it("rejects an evidence_result header whose statement is malformed, naming the statement", async () => {
      const source = fixture("result-root-book-bundle.json");
      const statement = bookHeaderOf(source, "result").statement as Obj;
      (statement.claims as Obj[])[2]!.verdict = "met"; // under GAP sufficiency
      const { bundle } = await sealEvidenceBundle(source);
      expect(await isResultRoot(bundle)).toBe(true);
      await expect(buildResultRoot(bundle)).rejects.toThrow(
        /root is not a Result v0: agent_input\.statement\.claims\[2\]\.verdict: met is not a verdict under sufficiency GAP/u,
      );

      const missing = fixture("result-root-book-bundle.json");
      delete bookHeaderOf(missing, "result").statement;
      const sealedMissing = (await sealEvidenceBundle(missing)).bundle;
      expect(await isResultRoot(sealedMissing)).toBe(true);
      await expect(buildResultRoot(sealedMissing)).rejects.toThrow(
        /agent_input\.statement: absent on the evidence_result record header/u,
      );

      const other = fixture("result-root-book-bundle.json");
      bookHeaderOf(other, "result").statement = {
        spec_version: "evaluation-summary/v1",
      };
      await expect(
        buildResultRoot((await sealEvidenceBundle(other)).bundle),
      ).rejects.toThrow(
        /agent_input\.statement\.spec_version: not a member of an Evidence Result v0; agent_input\.statement\.result_version: not evidence-result-v0/u,
      );
    });

    it("rejects a header of another record_type as not a Result root, naming the type", async () => {
      const source = fixture("result-root-book-bundle.json");
      bookHeaderOf(source, "result").record_type = "close";
      const { bundle } = await sealEvidenceBundle(source);
      expect(await isResultRoot(bundle)).toBe(false);
      await expect(buildResultRoot(bundle)).rejects.toThrow(EvidenceGraphError);
      await expect(buildResultRoot(bundle)).rejects.toThrow(
        /root is not a Result v0: agent_input is a book record header of record_type "close", not "evidence_result"/u,
      );
    });

    it("(c) a tampered statement inside the header is no longer a disclosed Result", async () => {
      const { bundle, ids } = await sealEvidenceBundle(
        fixture("result-root-book-bundle.json"),
      );
      const disclosures = bundle.disclosures as Record<string, Obj>;
      const header = structuredClone(
        disclosures[ids["result"]!]!.agent_input as Obj,
      );
      ((header.statement as Obj).claims as Obj[])[1]!.verdict = "met";
      const forged = {
        ...bundle,
        disclosures: {
          ...disclosures,
          [ids["result"]!]: { agent_input: header },
        },
      };
      expect(await isResultRoot(forged)).toBe(false);
      await expect(buildResultRoot(forged)).rejects.toThrow(
        /no disclosed member carries an evidence-result-v0 document or an evidence_result record header/u,
      );
    });
  });

  it("keeps its vocabularies in step with schemas/evidence-result-v0.json", () => {
    const schema = JSON.parse(
      readFileSync(
        new URL("../../schemas/evidence-result-v0.json", import.meta.url),
        "utf8",
      ),
    ) as { $defs: Record<string, Obj> };
    const defs = schema.$defs;
    expect(defs.Tier!.enum).toEqual([...TIERS]);
    expect(defs.Grade!.enum).toEqual([...GRADES]);
    expect(defs.Sufficiency!.enum).toEqual([...SUFFICIENCIES]);
    expect(defs.Verdict!.enum).toEqual([...VERDICTS]);
    expect(defs.EvidenceStatus!.enum).toEqual([...EVIDENCE_STATUSES]);
    expect(defs.DisclosedStatus!.enum).toEqual([...DISCLOSED_STATUSES]);
    expect((defs.ProofRef!.properties as Obj).kind).toEqual({
      enum: [...PROOF_KINDS],
    });
    expect(defs.Claim!.required).toEqual([...CLAIM_REQUIRED]);
    expect(defs.ReconcileTallies!.required).toEqual([...RECONCILE_TALLY_KEYS]);
    expect(defs.StateOfRecord!.enum).toEqual([...STATES_OF_RECORD]);
    expect(
      ((defs.EvidenceResult!.properties as Obj).result_version as Obj).const,
    ).toBe(RESULT_VERSION);
    // the mirror closes the top level exactly as the schema does, and no
    // further: the members it admits are the schema's own
    expect(defs.EvidenceResult!.additionalProperties).toBe(false);
    expect(Object.keys(defs.EvidenceResult!.properties as Obj)).toEqual([
      ...RESULT_MEMBERS,
    ]);
    // spec section 8a: the document and a claim admit x- members, and only
    // those two levels do
    const slot = { [`^${EXTENSION_PREFIX}`]: { $ref: "#/$defs/Extension" } };
    expect(defs.EvidenceResult!.patternProperties).toEqual(slot);
    expect(defs.Claim!.additionalProperties).toBe(false);
    expect(defs.Claim!.patternProperties).toEqual(slot);
    for (const [name, def] of Object.entries(defs))
      if (name !== "EvidenceResult" && name !== "Claim")
        expect(def.patternProperties, name).toBeUndefined();
  });

  it("reads the section 8a slot vectors as the schema does at the top level, and stays open-world below it", () => {
    const dir = new URL("../../vectors/evidence-result/", import.meta.url);
    const read = (name: string): unknown =>
      JSON.parse(readFileSync(new URL(name, dir), "utf8"));
    // schema-valid: x- members on the document and on a claim
    expect(
      validateEvidenceResult(read("pos-example-org-extended-result.json")),
    ).toEqual([]);
    expect(
      validateEvidenceResult(read("pos-judge-producer-x-judge-result.json")),
    ).toEqual([]);
    // schema-rejected at the top level: rejected here too, for the same member
    expect(
      validateEvidenceResult(read("neg-unprefixed-document-member.json")),
    ).toEqual(["judged_selection: not a member of an Evidence Result v0"]);
    // schema-rejected on a claim: the mirror is open-world below the top
    // level (Q6), so it accepts both. The schema checker rejects them.
    expect(
      validateEvidenceResult(read("neg-unprefixed-claim-member.json")),
    ).toEqual([]);
    expect(
      validateEvidenceResult(read("neg-judge-producer-unprefixed-result.json")),
    ).toEqual([]);
    // section 4.4's reason: a claim member, so the mirror accepts both
    // positives and, open-world below the top level, every reason negative
    // too. The schema checker rejects the negatives.
    for (const name of [
      "pos-example-org-reason-result.json",
      "pos-example-org-reason-unregistered-result.json",
      "neg-reason-uppercase.json",
      "neg-reason-on-countersigned-claim.json",
    ]) {
      expect(validateEvidenceResult(read(name))).toEqual([]);
    }
    // the prefix is case-sensitive, as the schema's ^x- pattern is
    const source = read("pos-example-org-claims-result.json") as Obj;
    expect(validateEvidenceResult({ ...source, "X-note": 1 })).toEqual([
      "X-note: not a member of an Evidence Result v0",
    ]);
  });

  it("ignores x- members: they change no headline, claim or verdict (spec section 8a)", async () => {
    const plainSource = fixture("result-root-bundle.json");
    const extendedSource = fixture("result-root-bundle.json");
    const extended = resultOf(extendedSource);
    // each x- member names a different outcome than the claim's own
    extended["x-buckets"] = { met: ["claim-2", "claim-3"] };
    for (const claim of extended.claims as Obj[]) {
      claim["x-verdict"] = "met";
      claim["x-sufficiency"] = "SATISFIED";
    }
    const plain = await buildResultRoot(
      (await sealEvidenceBundle(plainSource)).bundle,
    );
    const withExtensions = await buildResultRoot(
      (await sealEvidenceBundle(extendedSource)).bundle,
    );
    expect(withExtensions.coverage).toEqual(plain.coverage);
    expect(withExtensions.buckets).toEqual(plain.buckets);
    expect(withExtensions.claims).toEqual(plain.claims);
    expect(withExtensions.bucketCounts).toEqual(plain.bucketCounts);
    expect(withExtensions.countMismatches).toEqual(plain.countMismatches);
    expect(withExtensions.statedCoverage).toEqual(plain.statedCoverage);
    expect([...withExtensions.records.keys()]).toEqual([
      ...plain.records.keys(),
    ]);
  });

  it("carries reason with its kind and reads it for nothing else (spec section 4.4)", async () => {
    const plainSource = fixture("result-root-bundle.json");
    const reasonedSource = fixture("result-root-bundle.json");
    const tokens = [
      "counterparty_leg_signer_not_trusted",
      "later_revision_reason",
      "capsule_signature_did_not_verify",
    ];
    (resultOf(reasonedSource).claims as Obj[]).forEach((claim, i) => {
      claim.reason = tokens[i];
    });
    const plain = await buildResultRoot(
      (await sealEvidenceBundle(plainSource)).bundle,
    );
    const reasoned = await buildResultRoot(
      (await sealEvidenceBundle(reasonedSource)).bundle,
    );
    expect(
      reasoned.claims.map((claim) => [claim.reason, claim.reasonKind]),
    ).toEqual([
      ["counterparty_leg_signer_not_trusted", "setting"],
      ["later_revision_reason", "unregistered"],
      ["capsule_signature_did_not_verify", "finding"],
    ]);
    expect(plain.claims.every((claim) => claim.reason === undefined)).toBe(
      true,
    );
    expect(
      reasoned.claims.map(({ reason, reasonKind, ...rest }) => rest),
    ).toEqual(plain.claims);
    expect(reasoned.coverage).toEqual(plain.coverage);
    expect(reasoned.buckets).toEqual(plain.buckets);
    expect(reasoned.bucketCounts).toEqual(plain.bucketCounts);
    expect(reasoned.countMismatches).toEqual(plain.countMismatches);
    expect(reasoned.statedCoverage).toEqual(plain.statedCoverage);
    expect(REASON_KINDS.counterparty_leg_signature_did_not_verify).toBe(
      "finding",
    );
    expect(Object.hasOwn(REASON_KINDS, "toString")).toBe(false);
  });

  it("exposes applicability_as_of beside generated_at, only when stated (spec section 4.3)", async () => {
    const plainSource = fixture("result-root-bundle.json");
    const statedSource = fixture("result-root-bundle.json");
    // No claim is dated, so the as-of date changes no bucket.
    resultOf(statedSource).applicability_as_of = "2026-03-01";
    const plain = await buildResultRoot(
      (await sealEvidenceBundle(plainSource)).bundle,
    );
    const stated = await buildResultRoot(
      (await sealEvidenceBundle(statedSource)).bundle,
    );
    expect(Object.hasOwn(plain, "applicabilityAsOf")).toBe(false);
    expect(stated.applicabilityAsOf).toBe("2026-03-01");
    expect(stated.generatedAt).toBe(plain.generatedAt);
    expect(stated.generatedAt).toBe("2026-09-16T00:00:00Z");
    expect(stated.claims).toEqual(plain.claims);
    expect(stated.buckets).toEqual(plain.buckets);
    expect(stated.coverage).toEqual(plain.coverage);
  });

  it("carries subject_bundle and reads it for nothing else (spec section 4.5)", async () => {
    const plainSource = fixture("result-root-bundle.json");
    const namedSource = fixture("result-root-bundle.json");
    const digest = "0".repeat(63) + "1";
    for (const claim of resultOf(namedSource).claims as Obj[])
      claim.subject_bundle = { digest_alg: "SHA-256", digest };
    const plain = await buildResultRoot(
      (await sealEvidenceBundle(plainSource)).bundle,
    );
    const named = await buildResultRoot(
      (await sealEvidenceBundle(namedSource)).bundle,
    );
    expect(named.claims.map((claim) => claim.subjectBundle)).toEqual(
      named.claims.map(() => digest),
    );
    expect(
      plain.claims.every((claim) => claim.subjectBundle === undefined),
    ).toBe(true);
    expect(named.claims.map(({ subjectBundle, ...rest }) => rest)).toEqual(
      plain.claims,
    );
    expect(named.coverage).toEqual(plain.coverage);
    expect(named.buckets).toEqual(plain.buckets);
    expect(named.bucketCounts).toEqual(plain.bucketCounts);
    expect(named.countMismatches).toEqual(plain.countMismatches);
    expect(named.statedCoverage).toEqual(plain.statedCoverage);
  });

  it("mirrors subject_bundle's digest_alg and digest (spec section 4.5)", () => {
    const dir = new URL("../../vectors/evidence-result/", import.meta.url);
    const read = (name: string): unknown =>
      JSON.parse(readFileSync(new URL(name, dir), "utf8"));
    expect(
      validateEvidenceResult(
        read("pos-example-org-subject-bundle-result.json"),
      ),
    ).toEqual([]);
    // neg-subject-bundle-extra-member is left out: like every digest ref
    // here, the mirror does not reject an extra member; the schema does.
    for (const [name, finding] of [
      ["neg-subject-bundle-string", "claims[0].subject_bundle"],
      ["neg-subject-bundle-uppercase", "claims[0].subject_bundle.digest"],
      ["neg-subject-bundle-other-alg", "claims[0].subject_bundle.digest_alg"],
      ["neg-subject-bundle-list", "claims[0].subject_bundle"],
    ] as const)
      expect(validateEvidenceResult(read(`${name}.json`)), name).toContainEqual(
        expect.stringContaining(finding),
      );
  });

  it("compares a carried Bundle with subject_bundle as the shared binding vectors say (spec section 4.5)", async () => {
    const binding = JSON.parse(
      readFileSync(
        new URL(
          "../../vectors/evidence-result/binding/subject-bundle.json",
          import.meta.url,
        ),
        "utf8",
      ),
    ) as {
      count: number;
      cases: {
        name: string;
        subject_bundle?: { digest_alg: string; digest: string };
        bundle_text: string | null;
        bundle_digest?: string;
        expect: SubjectBundleBinding;
      }[];
    };
    expect(binding.cases).toHaveLength(binding.count);
    for (const c of binding.cases) {
      const carried =
        c.bundle_text === null ? undefined : (JSON.parse(c.bundle_text) as Obj);
      if (carried !== undefined)
        expect(await bundleDigest(carried), c.name).toBe(c.bundle_digest);
      // A match is not a pass: this named Bundle matches and fails its own
      // interval check.
      if (c.name === "matched-bundle-fails-checks")
        expect((await verifyBundle(carried)).intervalCoverage.status).toBe(
          "fail",
        );
      expect(
        await subjectBundleBinding(c.subject_bundle?.digest, carried),
        c.name,
      ).toBe(c.expect);
    }
    expect(new Set(binding.cases.map((c) => c.expect))).toEqual(
      new Set(["matched", "different", "not_carried", "unbound"]),
    );
  });

  it("rejects a key the schema does not define at the top level, and tolerates one below it", () => {
    const source = JSON.parse(
      readFileSync(
        new URL(
          "../../vectors/evidence-result/pos-example-org-claims-result.json",
          import.meta.url,
        ),
        "utf8",
      ),
    ) as Obj;
    expect(validateEvidenceResult(source)).toEqual([]);
    expect(validateEvidenceResult({ ...source, score: 0.97 })).toEqual([
      "score: not a member of an Evidence Result v0",
    ]);
    expect(
      validateEvidenceResult({ ...source, view: { spec_version: "view/v0" } }),
    ).toEqual([]);
    // below the top level the mirror is open-world, by design (Q6)
    const aggregate = source.aggregate as Obj;
    expect(
      validateEvidenceResult({
        ...source,
        aggregate: { ...aggregate, score: 0.97 },
        claims: (source.claims as Obj[]).map((claim) => ({
          ...claim,
          note: "tolerated",
        })),
      }),
    ).toEqual([]);
  });

  it("validates the committed positive vector and rejects the committed negatives", () => {
    const dir = new URL("../../vectors/evidence-result/", import.meta.url);
    const read = (name: string): unknown =>
      JSON.parse(readFileSync(new URL(name, dir), "utf8"));
    expect(
      validateEvidenceResult(read("pos-example-org-claims-result.json")),
    ).toEqual([]);
    expect(
      validateEvidenceResult(read("pos-example-org-coverage-result.json")),
    ).toEqual([]);
    for (const name of [
      "neg-aggregate-without-coverage.json",
      "neg-contract-ref-missing.json",
      "neg-met-with-sufficiency-gap.json",
      "neg-untiered-claim.json",
      "neg-disclosure-carrier-under-withheld.json",
    ])
      expect(validateEvidenceResult(read(name)), name).not.toEqual([]);
  });

  it("reads plan_ref and dataset_ref as digest refs present together (spec section 7.3)", () => {
    const dir = new URL("../../vectors/evidence-result/", import.meta.url);
    const read = (name: string): Obj =>
      JSON.parse(readFileSync(new URL(name, dir), "utf8")) as Obj;
    const source = read("pos-example-org-dataset-result.json");
    expect(validateEvidenceResult(source)).toEqual([]);
    expect(
      validateEvidenceResult(read("neg-dataset-ref-without-plan-ref.json")),
    ).toEqual(["plan_ref, dataset_ref: one is present without the other"]);
    const { dataset_ref: _dataset, ...planOnly } = source;
    expect(validateEvidenceResult(planOnly)).toEqual([
      "plan_ref, dataset_ref: one is present without the other",
    ]);
    expect(
      validateEvidenceResult(read("neg-plan-ref-inline-plan.json")),
    ).toEqual(["plan_ref.digest_alg", "plan_ref.digest"]);
  });
});

// ---------------------------------------------------------------------------
// The maintainer's adversarial review (2026-09-28): "headline values,
// especially the close state, are producer assertions nothing recomputes: a
// contested close relabelled 'agreed' validates, and 'not met: none' can
// hide a failure." Four fixes, each pinned here: the exact bucket partition,
// cross-checked counts, one headline document per root, and a close state
// derived from the cited Close's links.
// ---------------------------------------------------------------------------

describe("headline values are recomputed, never taken on the producer's word", () => {
  function bucketsOf(source: Obj): Obj {
    return (resultOf(source).aggregate as Obj).buckets as Obj;
  }

  it("(i) rejects a claim that appears in no bucket -- the producer's 'not met: none' over a not_met claim -- naming the claim and its verdict", async () => {
    const hidden = fixture("result-root-bundle.json");
    bucketsOf(hidden).not_met = []; // claim-2 is not_met; the headline says none
    await expect(
      buildResultRoot((await sealEvidenceBundle(hidden)).bundle),
    ).rejects.toThrow(
      /aggregate\.buckets: claim-2 \(not_met\) appears in no bucket/u,
    );
    await expect(
      buildResultRoot((await sealEvidenceBundle(hidden)).bundle),
    ).rejects.toThrow(/aggregate\.buckets: 2 entries for 3 claims/u);
  });

  it("(i) rejects a claim that appears twice across the buckets, and an entry count that is not the claim count", async () => {
    const twice = fixture("result-root-bundle.json");
    bucketsOf(twice).met = ["claim-1", "claim-1"];
    const sealed = (await sealEvidenceBundle(twice)).bundle;
    await expect(buildResultRoot(sealed)).rejects.toThrow(
      /aggregate\.buckets: claim-1 appears 2 times across the buckets/u,
    );
    await expect(buildResultRoot(sealed)).rejects.toThrow(
      /aggregate\.buckets: 4 entries for 3 claims/u,
    );
    // a claim moved into a second bucket with a matching verdict elsewhere
    // is caught by the verdict rule AND the partition
    const moved = fixture("result-root-bundle.json");
    bucketsOf(moved).not_evaluable = ["claim-3", "claim-2"];
    await expect(
      buildResultRoot((await sealEvidenceBundle(moved)).bundle),
    ).rejects.toThrow(/claim-2 appears 2 times across the buckets/u);
    // the honest partition is what the committed fixture carries
    const clean = await buildResultRoot(
      (await sealEvidenceBundle(fixture("result-root-bundle.json"))).bundle,
    );
    expect(clean.countMismatches).toEqual([]);
    expect(clean.bucketCounts).toEqual({
      met: 1,
      notMet: 1,
      notEvaluable: 1,
      failed: 0,
    });
  });

  it("(ii) recomputes evaluated and unresolved from the claims and carries every stated number the claims disagree with; excluded is carried as stated", async () => {
    const inflated = fixture("result-root-bundle.json");
    const coverage = (resultOf(inflated).aggregate as Obj).coverage as Obj;
    coverage.evaluated_population = 4; // three claims
    const result = await buildResultRoot(
      (await sealEvidenceBundle(inflated)).bundle,
    );
    expect(result.coverage).toEqual({
      evaluatedPopulation: 3,
      excludedNotApplicable: 1,
      unknownCount: 0,
    });
    expect(result.statedCoverage.evaluatedPopulation).toBe(4);
    expect(result.countMismatches).toEqual([
      { field: "evaluated_population", stated: 4, recomputed: 3 },
    ]);

    const unresolved = fixture("result-root-bundle.json");
    (resultOf(unresolved).claims as Obj[])[2]!.sufficiency = "UNKNOWN"; // verdict stays not_evaluable
    const hidden = await buildResultRoot(
      (await sealEvidenceBundle(unresolved)).bundle,
    );
    expect(hidden.coverage.unknownCount).toBe(1);
    expect(hidden.statedCoverage.unknownCount).toBe(0);
    expect(hidden.countMismatches).toEqual([
      { field: "unknown_count", stated: 0, recomputed: 1 },
    ]);
  });

  it("(ii) recomputeCounts: a producer 'not met: none' over a not_met claim yields the recomputed 1 and a mismatch -- the count path never returns the stated value", () => {
    // Through buildResultRoot this document is refused by the partition
    // gate (i); the count path is proven on its own so that no loosening of
    // the gate could ever draw the stated number.
    const source = fixture("result-root-bundle.json");
    bucketsOf(source).not_met = [];
    const counts = recomputeCounts(resultOf(source));
    expect(counts.bucketCounts).toEqual({
      met: 1,
      notMet: 1,
      notEvaluable: 1,
      failed: 0,
    });
    expect(counts.mismatches).toEqual([
      { field: "buckets.not_met", stated: 0, recomputed: 1 },
    ]);
    expect(counts.coverage.evaluatedPopulation).toBe(3);
  });

  it("(iii) rejects a bundle carrying two Result v0 documents, naming both, and a root carrying one in both members", async () => {
    const two = fixture("result-root-bundle.json");
    const disclosures = two.disclosures as Record<string, Obj>;
    disclosures["case-1"] = {
      ...disclosures["case-1"],
      agent_output: structuredClone(resultOf(two)),
    };
    const { bundle, ids } = await sealEvidenceBundle(two);
    expect(await isResultRoot(bundle)).toBe(true);
    await expect(buildResultRoot(bundle)).rejects.toThrow(EvidenceGraphError);
    await expect(buildResultRoot(bundle)).rejects.toThrow(
      new RegExp(
        `bundle carries 2 Result v0 documents: root ${ids["result"]} and ${ids["case-1"]}; a bundle has exactly one headline document`,
        "u",
      ),
    );

    const both = fixture("result-root-bundle.json");
    (both.disclosures as Record<string, Obj>).result = {
      agent_input: resultOf(both),
      agent_output: structuredClone(resultOf(both)),
    };
    await expect(
      buildResultRoot((await sealEvidenceBundle(both)).bundle),
    ).rejects.toThrow(
      /carries a Result v0 in both agent_output and agent_input; a bundle has exactly one headline document/u,
    );

    // a book-form Result beside a payload-form root is a second document too
    const book = fixture("result-root-bundle.json");
    (book.disclosures as Record<string, Obj>)["day-2"] = {
      agent_input: {
        record_type: "evidence_result",
        statement: structuredClone(resultOf(book)),
      },
    };
    await expect(
      buildResultRoot((await sealEvidenceBundle(book)).bundle),
    ).rejects.toThrow(/bundle carries 2 Result v0 documents/u);
  });

  describe("(iv) a close claim's state is read from the cited Close's inbound links in this bundle", () => {
    // test/testdata/result-root-close-bundle.json: claim-1 as before, plus
    // close-1 (type close) citing the airline book's Close `close-a` and the
    // peer's Close `close-b`, whose header carries `acknowledges -> close-a`.
    function closeLink(source: Obj): Obj {
      const header = ((source.disclosures as Obj)["close-b"] as Obj)
        .agent_input as Obj;
      return (header.links as Obj[])[0]!;
    }
    function closeClaim(source: Obj): Obj {
      return (resultOf(source).claims as Obj[])[1]!.close as Obj;
    }

    it("recognizes the close claim and recomputes AGREED from the acknowledges link, matching the assertion", async () => {
      const { bundle, ids } = await sealEvidenceBundle(
        fixture("result-root-close-bundle.json"),
      );
      const result = await buildResultRoot(bundle);
      const claim = result.claims[1]!;
      expect(claim).toMatchObject({
        id: "close-1",
        type: "close",
        recognized: true,
        support: "supported",
        verdict: "met",
        failed: false,
      });
      expect(claim.failure).toBeUndefined();
      expect(result.bucketCounts).toEqual({
        met: 2,
        notMet: 0,
        notEvaluable: 0,
        failed: 0,
      });
      expect(claim.close).toEqual({
        closeRef: ids["close-a"],
        bookId: "airline",
        keyId: KEY_A,
        keyVerified: true,
        period: {
          start: "2026-09-14T00:00:00Z",
          end: "2026-09-15T00:00:00Z",
        },
        asserted: "AGREED",
        derived: "AGREED",
        state: "AGREED",
        derivation: "recomputed",
        stateMismatch: false,
        peerRefMismatch: false,
        peer: "airline-sor",
        peerCloseRef: ids["close-b"],
        // the one counterparty link: from the named peer's book, under
        // the peer's own key -- all three parts of the third-pass rule
        links: [
          {
            type: "acknowledges",
            recordId: ids["close-b"],
            bookId: "airline-sor",
            keyId: KEY_B,
            keyVerified: true,
          },
        ],
        ignored: [],
      });
      expect(result.records.has(ids["close-a"]!)).toBe(true);
      expect(result.countMismatches).toEqual([]);
      expect(deriveCloseState([])).toBe("UNILATERAL");
      expect(
        deriveCloseState([
          { type: "acknowledges", recordId: "x" },
          { type: "rebuts", recordId: "y" },
        ]),
      ).toBe("CONTESTED");
    });

    it("a Close relabelled AGREED over a rebuts link is CONTESTED with a state mismatch -- never AGREED", async () => {
      const source = fixture("result-root-close-bundle.json");
      closeLink(source).type = "rebuts"; // the peer disputes; the Result still says AGREED
      const { bundle, ids } = await sealEvidenceBundle(source);
      const claim = (await buildResultRoot(bundle)).claims[1]!;
      expect(claim.close).toMatchObject({
        asserted: "AGREED",
        derived: "CONTESTED",
        state: "CONTESTED",
        derivation: "recomputed",
        stateMismatch: true,
        peerRefMismatch: false,
        links: [{ type: "rebuts", recordId: ids["close-b"] }],
      });
      // The mismatch FAILS the claim (#140 section 4.1: a verifier MUST
      // fail the claim on mismatch). The stated verdict is carried on the
      // model as the producer's word and is never counted: the claim is
      // under `failed`, not `met`, and the producer's `buckets.met` of two
      // reads as a count mismatch beside the recomputed one.
      expect(claim.failed).toBe(true);
      expect(claim.failure).toBe(
        "close_state mismatch: asserted AGREED, the cited Close's links read CONTESTED",
      );
      expect(claim.verdict).toBe("met");
      const result = await buildResultRoot(bundle);
      expect(result.bucketCounts).toEqual({
        met: 1,
        notMet: 0,
        notEvaluable: 0,
        failed: 1,
      });
      expect(result.countMismatches).toEqual([
        { field: "buckets.met", stated: 2, recomputed: 1 },
      ]);
      expect(result.coverage.evaluatedPopulation).toBe(2);
      expect(result.buckets.met).toEqual(["claim-1", "close-1"]); // the producer's listing, as written
    });

    it("a failed close claim never contributes to met, wherever the producer listed it -- recomputeCounts with the failed set", () => {
      const source = fixture("result-root-close-bundle.json");
      const counts = recomputeCounts(resultOf(source), new Set(["close-1"]));
      expect(counts.bucketCounts).toEqual({
        met: 1,
        notMet: 0,
        notEvaluable: 0,
        failed: 1,
      });
      expect(counts.mismatches).toEqual([
        { field: "buckets.met", stated: 2, recomputed: 1 },
      ]);
      // still in the evaluated population: the producer did evaluate it
      expect(counts.coverage.evaluatedPopulation).toBe(2);
      // and a failed claim's UNKNOWN sufficiency is withheld with the rest
      const unknown = fixture("result-root-close-bundle.json");
      const close = (resultOf(unknown).claims as Obj[])[1]!;
      close.sufficiency = "UNKNOWN";
      close.verdict = "not_evaluable";
      expect(
        recomputeCounts(resultOf(unknown), new Set(["close-1"])).coverage
          .unknownCount,
      ).toBe(0);
      expect(recomputeCounts(resultOf(unknown)).coverage.unknownCount).toBe(1);
    });

    it("a Close asserted AGREED whose peer never linked to it is UNILATERAL with a state mismatch", async () => {
      const source = fixture("result-root-close-bundle.json");
      closeLink(source).type = "cites"; // not an acknowledgement
      const claim = (
        await buildResultRoot((await sealEvidenceBundle(source)).bundle)
      ).claims[1]!;
      expect(claim.close).toMatchObject({
        asserted: "AGREED",
        derived: "UNILATERAL",
        state: "UNILATERAL",
        stateMismatch: true,
        links: [],
      });
      expect(claim.failed).toBe(true);
    });

    it("a peer_close_ref that is not the record carrying the link is a peer-ref mismatch, the state still recomputed -- and the claim FAILS (third pass)", async () => {
      const source = fixture("result-root-close-bundle.json");
      // cites the airline's own Close (in evidence[], so the evidence rule
      // passes) -- a record carrying no acknowledges link
      (closeClaim(source).peer_close_ref as Obj).digest = "close-a";
      const { bundle, ids } = await sealEvidenceBundle(source);
      const result = await buildResultRoot(bundle);
      const claim = result.claims[1]!;
      expect(claim.close).toMatchObject({
        state: "AGREED",
        stateMismatch: false,
        peerRefMismatch: true,
        peerCloseRef: ids["close-a"],
      });
      // Maintainer's third pass (2026-09-29): a peer_close_ref mismatch
      // fails the claim as #140's checker does -- the ref does not resolve
      // to the counterparty record actually found.
      expect(claim.failed).toBe(true);
      expect(claim.failedOn).toBe("peer_close_ref");
      expect(claim.failure).toBe(
        `peer_close_ref ${ids["close-a"]} is not the counterparty record carrying the acknowledges link that makes this Close AGREED`,
      );
      expect(result.bucketCounts).toEqual({
        met: 1,
        notMet: 0,
        notEvaluable: 0,
        failed: 1,
      });
    });

    it("a close whose cited Close is not a record in this bundle carries the asserted state as producer-asserted, never bare", async () => {
      const source = fixture("result-root-close-bundle.json");
      (closeClaim(source).close_ref as Obj).digest = ABSENT_ID;
      // the claim still puts the (absent) Close in evidence: the evidence
      // rule passes; the record is simply not supplied
      ((resultOf(source).claims as Obj[])[1]!.evidence as Obj[])[0]!.digest =
        ABSENT_ID;
      const claim = (
        await buildResultRoot((await sealEvidenceBundle(source)).bundle)
      ).claims[1]!;
      expect(claim.close).toMatchObject({
        closeRef: ABSENT_ID,
        asserted: "AGREED",
        state: "AGREED",
        derivation: "producer-asserted",
        stateMismatch: false,
        links: [],
      });
      expect(claim.close!.derived).toBeUndefined();
      // nothing to compare against: producer-asserted is not a failure
      expect(claim.failed).toBe(false);
    });

    // Maintainer's third pass (2026-09-29): "neither book_id nor signer
    // alone is enough, since a producer can mint a second book or a second
    // key equally easily." A link makes a state only from the named peer's
    // book under a different key. Each case below is the honest AGREED
    // bundle with ONE thing changed on the acknowledger or the Close; each
    // reads UNILATERAL (the acknowledgement made no state), carries the
    // state-mismatch marker, lists the ignored link with its reason, and
    // FAILS the claim -- never a verified AGREED.
    describe("the counterparty is the named peer's book under a different key (third pass)", () => {
      function peerHeader(source: Obj): Obj {
        return ((source.disclosures as Obj)["close-b"] as Obj)
          .agent_input as Obj;
      }
      function closeHeader(source: Obj): Obj {
        return ((source.disclosures as Obj)["close-a"] as Obj)
          .agent_input as Obj;
      }
      function record(source: Obj, alias: string): Obj {
        return (source.records as Obj[]).find(
          (entry) => entry.capsule_id === alias,
        )!;
      }
      async function neverAgreed(
        source: Obj,
        reason: string,
        ignoredType = "acknowledges",
        options: Parameters<typeof sealEvidenceBundle>[1] = {},
      ) {
        const { bundle, ids } = await sealEvidenceBundle(source, options);
        const result = await buildResultRoot(bundle);
        const claim = result.claims[1]!;
        expect(claim.close).toMatchObject({
          asserted: "AGREED",
          derived: "UNILATERAL",
          state: "UNILATERAL",
          derivation: "recomputed",
          stateMismatch: true,
          links: [],
        });
        expect(claim.close!.ignored).toHaveLength(1);
        expect(claim.close!.ignored[0]).toMatchObject({
          type: ignoredType,
          recordId: ids["close-b"],
          reason,
        });
        expect(claim.failed).toBe(true);
        expect(claim.failedOn).toBe("close_state");
        expect(claim.failure).toBe(
          `close_state mismatch: asserted AGREED, the cited Close's links read UNILATERAL (ignored ${ignoredType} from ${ids["close-b"]}: ${reason})`,
        );
        expect(claim.verdict).toBe("met"); // the producer's word, carried, never counted
        expect(result.bucketCounts).toEqual({
          met: 1,
          notMet: 0,
          notEvaluable: 0,
          failed: 1,
        });
        return { claim, ids };
      }

      it("(1) self-acknowledged: the acknowledger is from the Close's own book -- a producer cannot agree with itself", async () => {
        const source = fixture("result-root-close-bundle.json");
        peerHeader(source).book_id = "airline"; // the Close's own book (its own key is a different one; the book rule fails first)
        await neverAgreed(
          source,
          "the linking record is from the Close's own book",
        );
      });

      it("(2) third book: the acknowledger is from a book that is not the claim's named peer -- a different book is necessary, not sufficient", async () => {
        const source = fixture("result-root-close-bundle.json");
        peerHeader(source).book_id = "airline-audit"; // a third book, its own key
        await neverAgreed(
          source,
          "the linking record's book_id airline-audit is not the claim's named peer airline-sor",
        );
      });

      it("(2) a rebuttal from a third book makes no state either: never CONTESTED, the Close stays UNILATERAL", async () => {
        const source = fixture("result-root-close-bundle.json");
        peerHeader(source).book_id = "airline-audit";
        (peerHeader(source).links as Obj[])[0]!.type = "rebuts";
        await neverAgreed(
          source,
          "the linking record's book_id airline-audit is not the claim's named peer airline-sor",
          "rebuts",
        );
      });

      it("(3) same key: the named peer's book acknowledges, but under the Close's own key -- a second book minted by the same signer", async () => {
        const source = fixture("result-root-close-bundle.json");
        record(source, "close-b").key_id = KEY_A;
        await neverAgreed(
          source,
          "the linking record is signed under the Close's own key",
        );
      });

      it("(3) an acknowledger with no key_id cannot be shown to sign under a different key", async () => {
        const source = fixture("result-root-close-bundle.json");
        delete record(source, "close-b").key_id;
        await neverAgreed(source, "the linking record carries no key_id");
      });

      it("a Close with no book_id accepts no linker, not even the named peer's -- nothing can be its counterparty", async () => {
        const source = fixture("result-root-close-bundle.json");
        delete closeHeader(source).book_id;
        const { claim } = await neverAgreed(
          source,
          "the cited Close names no book_id, so nothing can be its counterparty",
        );
        expect(claim.close!.bookId).toBeUndefined();
      });

      it("a Close with no key_id accepts no linker: no signer can be shown to differ from its own", async () => {
        const source = fixture("result-root-close-bundle.json");
        delete record(source, "close-a").key_id;
        const { claim } = await neverAgreed(
          source,
          "the cited Close carries no key_id, so no signer can be shown to differ from its own",
        );
        expect(claim.close!.keyId).toBeUndefined();
      });

      it("a claim that names no peer takes no linker: with no named peer there is no counterparty", async () => {
        const source = fixture("result-root-close-bundle.json");
        delete closeClaim(source).peer;
        const { claim } = await neverAgreed(
          source,
          "the claim names no peer, so no book can be the counterparty",
        );
        expect(claim.close!.peer).toBeUndefined();
      });

      // Fourth pass (2026-09-29): "verify the signature under key_id, or
      // label it 'stated key_id (not verified)' and don't let it pass the
      // check". The key_id is verified when the record's local Producer
      // Envelope verifies over its recomputed capsule id and its kid is the
      // key_id; a key_id that does not verify never satisfies part (3).
      describe("(3) the key is VERIFIED under key_id, never taken as stated (fourth pass)", () => {
        it("a verified envelope under a different key counts: the link makes AGREED", async () => {
          const { bundle, ids } = await sealEvidenceBundle(
            fixture("result-root-close-bundle.json"),
          );
          const records = bundle.records as Obj[];
          const peer = records.find((r) => r.capsule_id === ids["close-b"])!;
          expect(typeof peer.signature).toBe("string"); // a real COSE_Sign1, hex
          const claim = (await buildResultRoot(bundle)).claims[1]!;
          expect(claim.close).toMatchObject({
            keyId: KEY_A,
            keyVerified: true,
            derived: "AGREED",
            stateMismatch: false,
            links: [
              {
                recordId: ids["close-b"],
                keyId: KEY_B,
                keyVerified: true,
              },
            ],
            ignored: [],
          });
          expect(claim.failed).toBe(false);
        });

        it("an acknowledger with a key_id but no signature is a stated key_id (not verified): it does not count", async () => {
          const source = fixture("result-root-close-bundle.json");
          const { claim } = await neverAgreed(
            source,
            `${UNVERIFIED_KEY_LABEL}: the linking record's Producer Envelope does not verify under its key_id`,
            "acknowledges",
            { unsigned: ["close-b"] },
          );
          expect(claim.close!.ignored[0]).toMatchObject({
            keyId: KEY_B,
            keyVerified: false,
          });
        });

        it("an acknowledger whose envelope is signed by another key than the key_id it states does not count", async () => {
          // the second book states the peer's key_id, but only the Close's
          // producer (or anyone else) signed it
          const source = fixture("result-root-close-bundle.json");
          await neverAgreed(
            source,
            `${UNVERIFIED_KEY_LABEL}: the linking record's Producer Envelope does not verify under its key_id`,
            "acknowledges",
            { signWith: { "close-b": "c" } },
          );
        });

        it("an envelope copied from another record does not verify over this record's capsule id", async () => {
          const source = fixture("result-root-close-bundle.json");
          const { bundle: donor, ids } = await sealEvidenceBundle(
            fixture("result-root-close-bundle.json"),
          );
          const closeA = (donor.records as Obj[]).find(
            (r) => r.capsule_id === ids["close-a"],
          )!;
          // close-b carries close-a's (valid, A-signed) envelope: kid A, payload close-a's id
          record(source, "close-b").signature = closeA.signature;
          await neverAgreed(
            source,
            `${UNVERIFIED_KEY_LABEL}: the linking record's Producer Envelope does not verify under its key_id`,
          );
        });

        it("a Close whose own key_id is only stated accepts no linker: its signer cannot be shown to differ", async () => {
          const source = fixture("result-root-close-bundle.json");
          const { claim } = await neverAgreed(
            source,
            `the cited Close's key_id is a ${UNVERIFIED_KEY_LABEL}: its Producer Envelope does not verify under it, so no signer can be shown to differ from its own`,
            "acknowledges",
            { unsigned: ["close-a"] },
          );
          expect(claim.close).toMatchObject({
            keyId: KEY_A,
            keyVerified: false,
          });
        });
      });

      it("counterpartyLinks: the three parts, each alone insufficient", () => {
        const close = { bookId: "a", keyId: KEY_A, keyVerified: true };
        const link = (bookId?: string, keyId?: string, keyVerified = true) => ({
          type: "acknowledges" as const,
          recordId: "r",
          ...(bookId === undefined ? {} : { bookId }),
          ...(keyId === undefined ? {} : { keyId, keyVerified }),
        });
        const counted = (
          c: { bookId?: string; keyId?: string; keyVerified?: boolean },
          peer: string | undefined,
          l: ReturnType<typeof link>,
        ) => counterpartyLinks(c, peer, [l]).links.length;
        expect(counted(close, "b", link("b", KEY_B))).toBe(1); // all three
        expect(counted(close, "b", link("a", KEY_B))).toBe(0); // own book
        expect(counted(close, "b", link("c", KEY_B))).toBe(0); // not the peer
        expect(counted(close, "b", link("b", KEY_A))).toBe(0); // own key
        expect(counted(close, "b", link(undefined, KEY_B))).toBe(0); // no book
        expect(counted(close, "b", link("b", undefined))).toBe(0); // no key
        expect(counted(close, undefined, link("b", KEY_B))).toBe(0); // no named peer
        expect(counted({ keyId: KEY_A }, "b", link("b", KEY_B))).toBe(0); // book-less Close
        expect(counted({ bookId: "a" }, "b", link("b", KEY_B))).toBe(0); // key-less Close
        expect(counted(close, "b", link("b", KEY_B, false))).toBe(0); // stated, not verified
        expect(
          counted(
            { bookId: "a", keyId: KEY_A, keyVerified: false },
            "b",
            link("b", KEY_B),
          ),
        ).toBe(0); // the Close's own key only stated
        const { ignored } = counterpartyLinks(close, "b", [link("a", KEY_B)]);
        expect(ignored).toEqual([
          {
            ...link("a", KEY_B),
            reason: "the linking record is from the Close's own book",
          },
        ]);
      });
    });

    // Maintainer's third pass, the in-evidence[] rule from #140's checker:
    // close_ref and peer_close_ref must be among the claim's own evidence
    // digests -- a claim reports only on a Close, and cites only a
    // state-making record, that it puts in evidence.
    describe("close_ref and peer_close_ref resolve inside the claim's evidence[] (third pass)", () => {
      function evidenceOf(source: Obj): Obj[] {
        return (resultOf(source).claims as Obj[])[1]!.evidence as Obj[];
      }

      it("close_ref outside evidence[] fails the claim, the state still recomputed", async () => {
        const source = fixture("result-root-close-bundle.json");
        evidenceOf(source).splice(0, 1); // drop the Close itself; the peer's record stays
        const { bundle, ids } = await sealEvidenceBundle(source);
        const result = await buildResultRoot(bundle);
        const claim = result.claims[1]!;
        expect(claim.close).toMatchObject({
          state: "AGREED",
          stateMismatch: false,
          peerRefMismatch: false,
        });
        expect(claim.failed).toBe(true);
        expect(claim.failedOn).toBe("evidence");
        expect(claim.failure).toBe(
          `close_ref ${ids["close-a"]} is not among the claim's evidence[] digests`,
        );
        expect(result.bucketCounts).toEqual({
          met: 1,
          notMet: 0,
          notEvaluable: 0,
          failed: 1,
        });
      });

      it("peer_close_ref outside evidence[] fails the claim", async () => {
        const source = fixture("result-root-close-bundle.json");
        evidenceOf(source).splice(1, 1); // drop the peer's acknowledging Close
        const { bundle, ids } = await sealEvidenceBundle(source);
        const claim = (await buildResultRoot(bundle)).claims[1]!;
        expect(claim.close).toMatchObject({ state: "AGREED" });
        expect(claim.failed).toBe(true);
        expect(claim.failedOn).toBe("evidence");
        expect(claim.failure).toBe(
          `peer_close_ref ${ids["close-b"]} is not among the claim's evidence[] digests`,
        );
      });

      it("both outside evidence[]: one failure naming both", async () => {
        const source = fixture("result-root-close-bundle.json");
        evidenceOf(source).splice(0, 2, {
          digest_alg: "SHA-256",
          digest: "day-1",
        });
        const { bundle, ids } = await sealEvidenceBundle(source);
        const claim = (await buildResultRoot(bundle)).claims[1]!;
        expect(claim.failedOn).toBe("evidence");
        expect(claim.failure).toBe(
          `close_ref ${ids["close-a"]} is not among the claim's evidence[] digests; peer_close_ref ${ids["close-b"]} is not among the claim's evidence[] digests`,
        );
      });

      it("the evidence rule is judged before the state: a self-acknowledged Close whose acknowledger is also outside evidence[] fails on evidence", async () => {
        const source = fixture("result-root-close-bundle.json");
        evidenceOf(source).splice(1, 1);
        ((source.disclosures as Obj)["close-b"] as Obj).agent_input = {
          ...(((source.disclosures as Obj)["close-b"] as Obj)
            .agent_input as Obj),
          book_id: "airline",
        };
        const claim = (
          await buildResultRoot((await sealEvidenceBundle(source)).bundle)
        ).claims[1]!;
        expect(claim.close!.stateMismatch).toBe(true);
        expect(claim.failedOn).toBe("evidence");
      });
    });

    describe("the close rules of spec section 4.1 beyond the link walk", () => {
      const ABSENT = "a".repeat(64);
      const PEER_ABSENT = "b".repeat(64);
      const claimOf = (source: Obj) => (resultOf(source).claims as Obj[])[1]!;
      /** The fixture with close-1 citing a Close and a peer record it does not hold. */
      function absent(state: string, verdict: string): Obj {
        const source = fixture("result-root-close-bundle.json");
        const claim = claimOf(source);
        const refs = [ABSENT, PEER_ABSENT].map((digest) => ({
          digest_alg: "SHA-256",
          digest,
        }));
        claim.evidence = refs;
        claim.presentation = {
          kind: "disclosure",
          status: "SATISFIED",
          evidence: refs,
        };
        Object.assign(claim.close as Obj, {
          close_state: state,
          close_ref: refs[0],
          peer_close_ref: refs[1],
        });
        setVerdict(source, verdict);
        return source;
      }
      function setVerdict(source: Obj, verdict: string): void {
        claimOf(source).verdict = verdict;
        const claims = resultOf(source).claims as Obj[];
        (resultOf(source).aggregate as Obj).buckets = Object.fromEntries(
          ["met", "not_met", "not_evaluable"].map((bucket) => [
            bucket,
            claims.filter((c) => c.verdict === bucket).map((c) => c.id),
          ]),
        );
      }
      const read = async (source: Obj) =>
        buildResultRoot((await sealEvidenceBundle(source)).bundle);
      /** Over a supplied Close whose counterparty link is a rebuttal. */
      function rebutted(state: string, verdict: string): Obj {
        const source = fixture("result-root-close-bundle.json");
        closeLink(source).type = "rebuts";
        closeClaim(source).close_state = state;
        setVerdict(source, verdict);
        return source;
      }

      it.each([
        ["recomputed", () => rebutted("CONTESTED", "met"), "recomputed"],
        [
          "asserted, the Close absent",
          () => absent("CONTESTED", "met"),
          "producer-asserted",
        ],
      ])("CONTESTED is never met: %s", async (_, source, derivation) => {
        const result = await read(source());
        expect(result.claims[1]).toMatchObject({
          recognized: true,
          failed: true,
          failedOn: "close_state",
          failure: "a CONTESTED close is never met",
          close: { state: "CONTESTED", derivation },
        });
        expect(result.bucketCounts).toMatchObject({ met: 1, failed: 1 });
      });

      it.each([
        [
          "CONTESTED not_met, recomputed",
          () => rebutted("CONTESTED", "not_met"),
        ],
        ["CONTESTED not_met, asserted", () => absent("CONTESTED", "not_met")],
        ["AGREED met, asserted", () => absent("AGREED", "met")],
        [
          "UNILATERAL without a peer, asserted",
          () => {
            const source = absent("UNILATERAL", "met");
            delete closeClaim(source).peer;
            delete closeClaim(source).peer_close_ref;
            return source;
          },
        ],
      ])("%s stands", async (_, source) => {
        const result = await read(source());
        expect(result.claims[1]).toMatchObject({
          recognized: true,
          failed: false,
        });
        expect(result.bucketCounts.failed).toBe(0);
      });

      const without: [string, (close: Obj) => void][] = [
        ["no peer", (c) => delete c.peer],
        ["an empty peer", (c) => (c.peer = "")],
        ["no peer_close_ref", (c) => delete c.peer_close_ref],
      ];
      it.each(
        ["AGREED", "CONTESTED"].flatMap((state) =>
          without.map(([label, edit]) => [state, label, edit] as const),
        ),
      )("%s with %s fails, the Close absent", async (state, _, edit) => {
        const source = absent(state, state === "AGREED" ? "met" : "not_met");
        edit(closeClaim(source));
        const result = await read(source);
        expect(result.claims[1]).toMatchObject({
          failed: true,
          failedOn: "close_state",
          failure: `${state} needs the named peer and the peer's record (peer, peer_close_ref)`,
        });
        expect(result.bucketCounts.failed).toBe(1);
      });

      it("a peer_close_ref that is no digest fails it", async () => {
        const source = absent("AGREED", "met");
        closeClaim(source).peer_close_ref = {
          digest_alg: "SHA-256",
          digest: 5,
        };
        expect((await read(source)).claims[1]).toMatchObject({
          failed: true,
          failedOn: "close_state",
        });
      });

      it("AGREED without peer_close_ref over a supplied Close keeps its reason", async () => {
        const source = fixture("result-root-close-bundle.json");
        delete closeClaim(source).peer_close_ref;
        expect((await read(source)).claims[1]).toMatchObject({
          failed: true,
          failedOn: "peer_close_ref",
        });
      });

      it.each<[string, () => Obj, boolean]>([
        ["CONTESTED with met", () => absent("CONTESTED", "met"), true],
        ["AGREED over a rebuttal", () => rebutted("AGREED", "met"), true],
        [
          "an unreadable body",
          () => {
            const source = absent("AGREED", "met");
            closeClaim(source).close_state = "SETTLED";
            return source;
          },
          true,
        ],
        ["an agreeing body", () => absent("AGREED", "met"), false],
      ])(
        "a claim of an unknown type is judged by its close body: %s",
        async (_, make, failed) => {
          const source = make();
          claimOf(source).type = "closing";
          const result = await read(source);
          expect(result.claims[1]).toMatchObject({
            type: "closing",
            recognized: false,
            failed,
            ...(failed ? { failedOn: "close_state" } : {}),
          });
          expect(result.claims[1]!.close).toBeUndefined();
          expect(result.bucketCounts.failed).toBe(failed ? 1 : 0);
        },
      );

      it("reads the counterparty's links for a claim of an unknown type", async () => {
        // no claim has the close type, so only the body asks for the links
        const over = async (source: Obj) => {
          claimOf(source).type = "closing";
          return (await read(source)).claims[1]!;
        };
        expect(
          await over(fixture("result-root-close-bundle.json")),
        ).toMatchObject({ recognized: false, failed: false });
        expect((await over(rebutted("AGREED", "met"))).failure).toBe(
          "close_state mismatch: asserted AGREED, the cited Close's links read CONTESTED",
        );
      });

      it.each([
        ["reconcile", 1, "not_met", "sufficiency"],
        ["close", 0, "met", "close_state"],
      ])(
        "a claim of an unknown type with both bodies is judged by both: the %s body fails",
        async (_, unresolved, verdict, on) => {
          const source = absent("CONTESTED", verdict);
          Object.assign(claimOf(source), {
            type: "closing",
            reconcile: {
              join_key: "order_id",
              peer: "book-b",
              period: {
                start: "2026-09-01T00:00:00Z",
                end: "2026-10-01T00:00:00Z",
              },
              tallies: {
                matched: 1,
                a_only: 0,
                b_only: 0,
                conflicting: 0,
                insufficient: 0,
                unresolved,
              },
              state_of_record: "none",
            },
          });
          expect((await read(source)).claims[1]).toMatchObject({
            recognized: false,
            failed: true,
            failedOn: on,
          });
        },
      );
    });

    it("a close body on a claim without the close type fails it", async () => {
      const source = fixture("result-root-close-bundle.json");
      delete (resultOf(source).claims as Obj[])[1]!.type;
      const result = await buildResultRoot(
        (await sealEvidenceBundle(source)).bundle,
      );
      expect(result.claims[1]).toMatchObject({
        type: "requirement",
        failed: true,
        failedOn: "close_state",
      });
      expect(result.bucketCounts).toMatchObject({ met: 1, failed: 1 });
    });

    it.each<[string, (source: Obj) => void]>([
      ["an unknown state", (s) => (closeClaim(s).close_state = "SETTLED")],
      ["no close_ref", (s) => delete closeClaim(s).close_ref],
      ["no body", (s) => delete (resultOf(s).claims as Obj[])[1]!.close],
    ])(
      "a close claim with %s stays an unrecognized row, never a state, and fails",
      async (_, edit) => {
        const source = fixture("result-root-close-bundle.json");
        edit(source);
        const result = await buildResultRoot(
          (await sealEvidenceBundle(source)).bundle,
        );
        const claim = result.claims[1]!;
        expect(claim).toMatchObject({
          type: "close",
          recognized: false,
          failed: true,
          failedOn: "close_state",
          failure:
            "close_state cannot be read: the claim's close body is absent or malformed",
        });
        expect(claim.close).toBeUndefined();
        expect(result.bucketCounts).toMatchObject({ met: 1, failed: 1 });
      },
    );
  });
});

// ---------------------------------------------------------------------------
// resolveCarriedInput: an evidence-book published_capsule record's own
// agent_input is the book header; the capsule it carries, and that capsule's
// agent_input original, ride as payloads (evidencebook/payloads). Every link
// is checked -- header -> capsule bytes -> capsule id -> original.
// ---------------------------------------------------------------------------

describe("resolveCarriedInput", () => {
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
    original?: unknown;
    originalBytes?: Uint8Array<ArrayBuffer>;
    withOriginal?: boolean;
    subjectRef?: string;
    tamperCapsule?: boolean;
    mark?: string;
  }): Promise<{ header: Obj; payloads: Obj }> {
    const original = options?.original ?? report;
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
        compute_attestation: {
          agent_input_digest: await jsonDigest(report),
          ...(options?.mark === undefined
            ? {}
            : { agent_input_commitment: options.mark }),
        },
      },
      operator: "test",
      spec_version: "draft-mih-scitt-agent-action-capsule-05",
      timestamp: "2026-09-23T23:59:59Z",
    };
    capsule.capsule_id = await computeCapsuleId(capsule as never);
    if (options?.tamperCapsule) capsule.operator = "someone-else";
    const capsuleBytes = enc.encode(JSON.stringify(capsule));
    const envelopeBytes = Uint8Array.from([0xd2, 0x84, 0x58, 0x4c]);
    const originalBytes =
      options?.originalBytes ?? enc.encode(JSON.stringify(original));
    const parts: Uint8Array<ArrayBuffer>[] = [capsuleBytes, envelopeBytes];
    if (options?.withOriginal !== false) parts.push(originalBytes);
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
        subject_ref: options?.subjectRef ?? capsule.capsule_id,
        payload_commitments: commitments,
      },
      payloads,
    };
  }

  // How a report record reads through reportState and both claims-fallback
  // gates (reportSealedDay's stated-timestamp day, claimsCitedCase's case),
  // the claim citing the report record and this conversation's case record.
  const conversation = "benchmark:airline:task-1:trial-1";
  const caseDigest = "ee".repeat(32);
  async function gates(
    header: Obj,
    payloads: Obj,
  ): Promise<{ state: string; day?: string; case?: string }> {
    const checked = await carriedCapsuleCommitment(header, payloads);
    const reportRecord = {
      capsuleId: header.subject_ref as string,
      agentInput: { state: "disclosed", payload: header },
      carriedInput: (await resolveCarriedInput(header, payloads))!,
      ...(checked === undefined
        ? {}
        : {
            carriedCapsuleId: checked.capsuleId,
            carriedInputDigest: checked.inputDigest,
            stated: checked.stated,
          }),
      agentOutput: { state: "absent" },
      cites: [],
    } as unknown as CitedRecord;
    const caseRecord = {
      capsuleId: caseDigest,
      agentInput: { state: "withheld" },
      carriedInput: { state: "withheld" },
      carriedCapsuleId: caseDigest,
      carriedInputDigest: "ff".repeat(32),
      carriedActionId: `urn:${conversation}`,
      agentOutput: { state: "absent" },
      cites: [],
    } as unknown as CitedRecord;
    const records = new Map<string, CitedRecord>([
      [header.subject_ref as string, reportRecord],
      [caseDigest, caseRecord],
    ]);
    const claim = {
      id: `${conversation}::req-1`,
      evidence: [
        { digest: header.subject_ref as string },
        { digest: caseDigest },
      ],
    } as unknown as ResultClaim;
    const day = reportSealedDay(records, claim);
    const found = claimsCitedCase(records, conversation, [claim]);
    return {
      state: reportState(records, claim),
      ...(day === undefined ? {} : { day }),
      ...(found === undefined ? {} : { case: found }),
    };
  }

  it("a withheld report (original left out) unlocks both claims-fallback gates", async () => {
    const { header, payloads } = await carried({ withOriginal: false });
    expect(await gates(header, payloads)).toEqual({
      state: "withheld",
      day: "2026-09-23",
      case: caseDigest,
    });
    // An original committed but left out of the payloads is withheld too.
    const left = await carried();
    const commitments = left.header.payload_commitments as string[];
    delete left.payloads[commitments[2]!];
    expect(await resolveCarriedInput(left.header, left.payloads)).toEqual({
      state: "withheld",
    });
    expect(await gates(left.header, left.payloads)).toEqual({
      state: "withheld",
      day: "2026-09-23",
      case: caseDigest,
    });
  });

  it("reads an unknown mark as not checked only when a value was supplied, not the envelope", async () => {
    const given = await carried({ mark: "other/1" });
    expect(
      await resolveCarriedInput(given.header, given.payloads),
    ).toMatchObject({ state: "disclosure_unchecked" });
    const none = await carried({ mark: "other/1", withOriginal: false });
    expect(await resolveCarriedInput(none.header, none.payloads)).toMatchObject(
      { state: "withheld" },
    );
  });

  it("keeps a corrupted payload under an unknown mark a mismatch, beside a good original too", async () => {
    for (const index of [1, 2]) {
      const broken = await carried({ mark: "other/1" });
      const commitments = (broken.header as { payload_commitments: string[] })
        .payload_commitments;
      broken.payloads[commitments[index]!] = "AAAA";
      expect(await resolveCarriedInput(broken.header, broken.payloads)).toEqual(
        { state: "disclosure_mismatch" },
      );
    }
  });

  it("discloses the carried capsule's agent_input original when every link checks", async () => {
    const { header, payloads } = await carried();
    expect(await resolveCarriedInput(header, payloads)).toEqual({
      state: "disclosed",
      payload: report,
    });
  });

  it("reads a record published before the book carried originals (two payloads) as withheld, never as the header", async () => {
    const { header, payloads } = await carried({ withOriginal: false });
    expect(await resolveCarriedInput(header, payloads)).toEqual({
      state: "withheld",
    });
  });

  it("reads a supplied original that is not the capsule's committed preimage as a mismatch, never withheld, and it unlocks no claims fallback", async () => {
    const { header, payloads } = await carried({
      original: { ...report, period: "day:2026-01-01" },
    });
    expect(await resolveCarriedInput(header, payloads)).toEqual({
      state: "disclosure_mismatch",
    });
    expect(await gates(header, payloads)).toEqual({ state: "mismatch" });
  });

  it("reads supplied payload bytes that do not hash to their commitment as a mismatch, never withheld, and they unlock no claims fallback", async () => {
    const { header, payloads } = await carried();
    const commitments = header.payload_commitments as string[];
    payloads[commitments[2]!] = b64url(
      enc.encode(JSON.stringify({ ...report, period: "day:2026-01-01" })),
    );
    expect(await resolveCarriedInput(header, payloads)).toEqual({
      state: "disclosure_mismatch",
    });
    expect(await gates(header, payloads)).toEqual({ state: "mismatch" });
    // Bytes that are not base64url at all fail the same way.
    payloads[commitments[2]!] = "not base64url!";
    expect(await gates(header, payloads)).toEqual({ state: "mismatch" });
    // And a failing payload beside a disclosing one still breaks the link.
    const both = await carried();
    const all = both.header.payload_commitments as string[];
    both.payloads[all[1]!] = b64url(enc.encode("tampered envelope"));
    expect(await resolveCarriedInput(both.header, both.payloads)).toEqual({
      state: "disclosure_mismatch",
    });
  });

  it("is a mismatch when the carried capsule is not the one the header names, or does not recompute to its own id", async () => {
    const named = await carried({ subjectRef: "cd".repeat(32) });
    expect(await resolveCarriedInput(named.header, named.payloads)).toEqual({
      state: "disclosure_mismatch",
    });
    const tampered = await carried({ tamperCapsule: true });
    expect(
      await resolveCarriedInput(tampered.header, tampered.payloads),
    ).toEqual({ state: "disclosure_mismatch" });
  });

  it("discloses an original attached at disclose time, keyed by the capsule id, when it is the committed preimage", async () => {
    const { header, payloads } = await carried({ withOriginal: false });
    const originals = {
      [header.subject_ref as string]: b64url(
        enc.encode(JSON.stringify(report)),
      ),
    };
    expect(await resolveCarriedInput(header, payloads, originals)).toEqual({
      state: "disclosed",
      payload: report,
    });
  });

  it("is a mismatch when the attached original is not the committed preimage, and withheld when another capsule's is attached", async () => {
    const { header, payloads } = await carried({ withOriginal: false });
    const wrong = {
      [header.subject_ref as string]: b64url(
        enc.encode(JSON.stringify({ ...report, period: "day:2026-01-01" })),
      ),
    };
    expect(await resolveCarriedInput(header, payloads, wrong)).toEqual({
      state: "disclosure_mismatch",
    });
    const elsewhere = {
      ["cd".repeat(32)]: b64url(enc.encode(JSON.stringify(report))),
    };
    expect(await resolveCarriedInput(header, payloads, elsewhere)).toEqual({
      state: "withheld",
    });
  });

  it("a report capsule whose bytes are missing or corrupted resolves withheld, but has no checked carried capsule, so reportState says invalid, never withheld", async () => {
    const intact = await carried({ withOriginal: false });
    const commitment = await carriedCapsuleCommitment(
      intact.header,
      intact.payloads,
    );
    expect(commitment?.actionId).toBe("urn:test:report");
    const asRecord = async (
      header: Obj,
      payloads: Obj,
    ): Promise<CitedRecord> => {
      const checked = await carriedCapsuleCommitment(header, payloads);
      return {
        capsuleId: header.subject_ref as string,
        agentInput: { state: "disclosed", payload: header },
        carriedInput: (await resolveCarriedInput(header, payloads))!,
        ...(checked === undefined
          ? {}
          : {
              carriedCapsuleId: checked.capsuleId,
              carriedInputDigest: checked.inputDigest,
            }),
        agentOutput: { state: "absent" },
        cites: [],
      } as unknown as CitedRecord;
    };
    const claim = {
      evidence: [{ digest: intact.header.subject_ref as string }],
    } as unknown as ResultClaim;
    const state = async (header: Obj, payloads: Obj) =>
      reportState(
        new Map([
          [header.subject_ref as string, await asRecord(header, payloads)],
        ]),
        claim,
      );
    expect(await state(intact.header, intact.payloads)).toBe("withheld");
    const commitments = intact.header.payload_commitments as string[];
    const corrupted = { ...intact.payloads };
    corrupted[commitments[0]!] = b64url(enc.encode('{"capsule_id":"x"}'));
    expect(await resolveCarriedInput(intact.header, corrupted)).toEqual({
      state: "withheld",
    });
    expect(await state(intact.header, corrupted)).toBe("invalid");
    const missing = { ...intact.payloads };
    delete missing[commitments[0]!];
    expect(await state(intact.header, missing)).toBe("invalid");
    const noCommitments = { ...intact.header, payload_commitments: [] };
    expect(await state(noCommitments, intact.payloads)).toBe("invalid");
  });

  it("still reads an original committed as a third book payload", async () => {
    const { header, payloads } = await carried();
    expect(await resolveCarriedInput(header, payloads, {})).toEqual({
      state: "disclosed",
      payload: report,
    });
  });

  it("is not applicable to anything but a published_capsule header", async () => {
    const { payloads } = await carried();
    expect(
      await resolveCarriedInput({ record_type: "evidence_result" }, payloads),
    ).toBeUndefined();
    expect(await resolveCarriedInput(report, payloads)).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// A claim cites a published capsule by its own id; a book bundle supplies it
// as the evidence-book record that carries it (record id != capsule id). The
// claim is supported through that record only when the record's header is
// disclosed, matches its committed digest, and names the cited id as its
// subject_ref. Before this, every requirement claim of a real day's book
// bundle read `unsupported` -- and the outcome-report card drew every
// conversation as missed.
// ---------------------------------------------------------------------------

describe("claims citing a capsule a book record carries", () => {
  const enc = new TextEncoder();
  const b64url = (bytes: Uint8Array): string =>
    btoa(String.fromCharCode(...bytes))
      .replaceAll("+", "-")
      .replaceAll("/", "_")
      .replace(/=+$/u, "");

  // A real capsule, so its id is recomputed from its own bytes
  // (computeCapsuleId) rather than taken from the header's self-asserted
  // subject_ref -- a dishonest book could set subject_ref to anything,
  // including a claim's own cited evidence digest, with no real capsule
  // behind it (the case the second test below exists to close).
  async function carriedCapsule(options?: {
    // Omit model_attestation, so the capsule commits no agent_input digest.
    noAttestation?: boolean;
    // The capsule_id written into the capsule's bytes, in place of its
    // recomputed id.
    statedId?: string;
  }): Promise<{ id: string; digest: string }> {
    const capsule: Obj = {
      action_id: "urn:test:carried",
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
        compute_attestation: { agent_input_digest: "ef".repeat(32) },
      },
      operator: "test",
      spec_version: "draft-mih-scitt-agent-action-capsule-05",
      timestamp: "2026-09-23T23:59:59Z",
    };
    if (options?.noAttestation) delete capsule.model_attestation;
    const id = await computeCapsuleId(capsule as never);
    capsule.capsule_id = options?.statedId ?? id;
    const bytes = enc.encode(JSON.stringify(capsule));
    const digest = await sha256Hex(bytes);
    carriedPayloads[digest] = b64url(bytes);
    return { id, digest };
  }

  let carriedPayloads: Record<string, string>;

  function bookCited(
    citedDigest: string,
    header: { subjectRef: string; commitments: string[] },
  ): Obj {
    const source = fixture("result-root-book-bundle.json");
    const statement = (
      ((source.disclosures as Obj).result as Obj).agent_input as Obj
    ).statement as Obj;
    const claim = (statement.claims as Obj[])[0]!;
    const cite = (refs: Obj[]): void => {
      for (const ref of refs)
        if (ref.digest === "day-1") ref.digest = citedDigest;
    };
    cite(claim.evidence as Obj[]);
    cite((claim.presentation as Obj).evidence as Obj[]);
    (source.disclosures as Obj)["day-1"] = {
      agent_input: {
        v: 1,
        book_id: "sealed-fixture-log",
        record_type: "published_capsule",
        epistemic_type: "producer_claim",
        subject_ref: header.subjectRef,
        payload_commitments: header.commitments,
        links: [],
      },
    };
    source.extensions = { "evidencebook/payloads": carriedPayloads };
    return source;
  }

  it("resolves the cited capsule id to the book record carrying it, keeping the cited id", async () => {
    carriedPayloads = {};
    const { id, digest } = await carriedCapsule();
    const { bundle, ids } = await sealEvidenceBundle(
      bookCited(id, { subjectRef: id, commitments: [digest] }),
    );
    const result = await buildResultRoot(bundle);
    const claim = result.claims.find((c) => c.id === "claim-1")!;
    expect(claim.evidence.map((e) => e.resolved)).toEqual([true, true]);
    expect(claim.support).toBe("supported");
    const record = result.records.get(id)!;
    expect(record.capsuleId).toBe(id);
    expect(record.bookRecordId).toBe(ids["day-1"]);
    expect(record.agentInput.state).toBe("disclosed");
  });

  it("never resolves through a header whose subject_ref the carried capsule's own recomputed id does not match", async () => {
    // The capsule is real and genuinely committed (payload_commitments is
    // correct and passes resolveDisclosure's own commitment check) -- only
    // subject_ref lies, naming the claim's cited digest instead of the
    // capsule's true recomputed id. Before the fix, bookCarrier trusted
    // subject_ref directly and this claim would resolve as supported with
    // no real capsule behind the citation.
    carriedPayloads = {};
    const forged = "ab".repeat(32);
    const { digest } = await carriedCapsule();
    const { bundle } = await sealEvidenceBundle(
      bookCited(forged, { subjectRef: forged, commitments: [digest] }),
    );
    const result = await buildResultRoot(bundle);
    const claim = result.claims.find((c) => c.id === "claim-1")!;
    expect(claim.evidence[0]).toEqual({ digest: forged, resolved: false });
    expect(claim.support).toBe("unsupported");
    expect(result.records.has(forged)).toBe(false);
  });

  it("resolves a carried capsule that commits no agent_input digest", async () => {
    // model_attestation is RECOMMENDED, not required, so a conforming
    // capsule may commit no agent_input digest; its id still checks.
    carriedPayloads = {};
    const { id, digest } = await carriedCapsule({ noAttestation: true });
    const { bundle } = await sealEvidenceBundle(
      bookCited(id, { subjectRef: id, commitments: [digest] }),
    );
    const result = await buildResultRoot(bundle);
    const claim = result.claims.find((c) => c.id === "claim-1")!;
    expect(claim.evidence[0]).toEqual({ digest: id, resolved: true });
    expect(claim.support).toBe("supported");
    expect(result.records.has(id)).toBe(true);
  });

  it("never resolves when the capsule's bytes and the header both state a forged id", async () => {
    // The strongest forgery: capsule_id inside the committed bytes and the
    // header's subject_ref both name the cited digest. Only the recomputed
    // id differs.
    carriedPayloads = {};
    const forged = "ab".repeat(32);
    const { digest } = await carriedCapsule({ statedId: forged });
    const { bundle } = await sealEvidenceBundle(
      bookCited(forged, { subjectRef: forged, commitments: [digest] }),
    );
    const result = await buildResultRoot(bundle);
    const claim = result.claims.find((c) => c.id === "claim-1")!;
    expect(claim.evidence[0]).toEqual({ digest: forged, resolved: false });
    expect(claim.support).toBe("unsupported");
    expect(result.records.has(forged)).toBe(false);
  });

  it("never resolves when only the capsule's stated capsule_id differs from its recomputed id", async () => {
    carriedPayloads = {};
    const { id, digest } = await carriedCapsule({ statedId: "cd".repeat(32) });
    const { bundle } = await sealEvidenceBundle(
      bookCited(id, { subjectRef: id, commitments: [digest] }),
    );
    const result = await buildResultRoot(bundle);
    const claim = result.claims.find((c) => c.id === "claim-1")!;
    expect(claim.evidence[0]).toEqual({ digest: id, resolved: false });
    expect(claim.support).toBe("unsupported");
    expect(result.records.has(id)).toBe(false);
  });

  it("never resolves through a header that does not match its record's committed digest", async () => {
    // subject_ref stays the capsule's true id, so the identity check passes:
    // only the header's commitment fails.
    carriedPayloads = {};
    const { id, digest } = await carriedCapsule();
    const { bundle, ids } = await sealEvidenceBundle(
      bookCited(id, { subjectRef: id, commitments: [digest] }),
    );
    const header = ((bundle.disclosures as Obj)[ids["day-1"]!] as Obj)
      .agent_input as Obj;
    header.book_id = "another-log";
    const result = await buildResultRoot(bundle);
    const claim = result.claims.find((c) => c.id === "claim-1")!;
    expect(claim.evidence[0]).toEqual({ digest: id, resolved: false });
    expect(claim.support).toBe("unsupported");
    expect(result.records.has(id)).toBe(false);
  });
});
