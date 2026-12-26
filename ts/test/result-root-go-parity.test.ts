// vectors/result-root/: the Result-root gate's shared cases. This file is
// their generator (AAC_WRITE_VECTORS=1 writes them; python/scripts/
// generate_all_vectors.py runs it) and the TypeScript side of the check:
// every case's expectation must be what ts/src/result-root-gate.ts decides.
// go/evidenceresult/root_test.go runs the same file through RootOf and
// CarriesResult, so the two gates cannot drift.
import { createHash } from "node:crypto";
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { resolve as resolvePath } from "node:path";
import { describe, expect, it } from "vitest";
import { verifiedBundleContext } from "../src/bundle.js";
import { EvidenceGraphError } from "../src/evidence-graph.js";
import { buildResultRoot, isResultRoot } from "../src/result-root.js";
import {
  RECORD_HEADER_MEMBER,
  RootGateError,
  resultRootGate,
  rootCarriesResult,
} from "../src/result-root-gate.js";
import { sealEvidenceBundle } from "./helpers/sealed-bundle.js";

type Obj = Record<string, unknown>;
const VECTORS = resolvePath(process.cwd(), "..", "vectors");
const DIR = resolvePath(VECTORS, "result-root");
const sha256 = (bytes: Buffer | string): string =>
  createHash("sha256").update(bytes).digest("hex");

/** A Result as the gate sees it: it names itself one. The gate never validates it. */
const DOC: Obj = { result_version: "evidence-result-v0", note: "gate case" };
const header = (statement?: unknown): Obj =>
  statement === undefined
    ? { record_type: "evidence_result" }
    : { record_type: "evidence_result", statement };
const BOOK = header(DOC);
const PLAIN: Obj = { task: "an ordinary input" };
const INLINE: Obj = { record_type: "published_capsule", book_id: "book-a" };
const ABSENT_ID = "f".repeat(64);

/**
 * A Result of two claims, both stated met: a requirement claim that stands,
 * and a reconcile claim edited so that it cannot stand.
 */
function withFailing(edit: (claim: Obj) => void): Obj {
  const claim = (id: string, digest: string): Obj => {
    const evidence = [{ digest_alg: "SHA-256", digest }];
    return {
      id,
      contract_ref: "contract-1@1",
      requirement_ref: `req-${id}`,
      tier: "recomputed",
      grade: "self-attested",
      sufficiency: "SATISFIED",
      verdict: "met",
      evidence,
      proofs: [],
      presentation: { kind: "disclosure", status: "SATISFIED", evidence },
    };
  };
  const reconcile: Obj = {
    ...claim("claim-2", "other-2"),
    type: "reconcile",
    reconcile: {
      join_key: "order_id",
      peer: "book-b",
      period: { start: "2026-09-01T00:00:00Z", end: "2026-10-01T00:00:00Z" },
      tallies: {
        matched: 5,
        a_only: 0,
        b_only: 0,
        conflicting: 0,
        insufficient: 0,
        unresolved: 2,
      },
      state_of_record: "none",
    },
  };
  edit(reconcile);
  return {
    result_version: "evidence-result-v0",
    generated_at: "2026-10-01T00:00:00Z",
    claims: [claim("claim-1", "other-1"), reconcile],
    aggregate: {
      coverage: {
        evaluated_population: 2,
        excluded_not_applicable: 0,
        unknown_count: 0,
      },
      buckets: {
        met: ["claim-1", "claim-2"],
        not_met: [],
        not_evaluable: [],
      },
    },
  };
}
/** What a verifier that keeps the page makes of such a Result. */
const oneFailed = (failed_on: string) => ({
  failed_claims: [{ id: "claim-2", failed_on }],
  bucket_counts: { met: 1, not_met: 0, not_evaluable: 0, failed: 1 },
});
type Verified = ReturnType<typeof oneFailed>;

/** Make the second claim a close claim over a Close the bundle does not hold. */
function asClose(claim: Obj, close: Obj): void {
  const refs = ["a", "b"].map((c) => ({
    digest_alg: "SHA-256",
    digest: c.repeat(64),
  }));
  delete claim.reconcile;
  Object.assign(claim, {
    type: "close",
    evidence: refs,
    presentation: { kind: "disclosure", status: "SATISFIED", evidence: refs },
    close: {
      period: { start: "2026-09-01T00:00:00Z", end: "2026-10-01T00:00:00Z" },
      close_ref: refs[0],
      peer: "book-b",
      peer_close_ref: refs[1],
      ...close,
    },
  });
}

interface Source {
  /** Per alias: the record's extra members and its disclosed members. */
  readonly records?: Record<string, Obj>;
  readonly disclosures?: Record<string, Obj>;
}

/** After sealing: change what the verifier sees, by sealed id. */
type After = (bundle: Obj, ids: Readonly<Record<string, string>>) => void;

interface Case {
  readonly name: string;
  readonly description: string;
  readonly source: Source;
  readonly after?: After;
  /** Expectation with aliases, resolved to sealed ids when written. */
  readonly expect: {
    readonly carries: boolean;
    readonly root?: { member: string; form: string; document: unknown };
    readonly error?: {
      kind: string;
      capsule_id?: string;
      not_result?: Obj;
      carriers?: { capsule_id: string; member: string; form: string }[];
    };
  };
  /**
   * For a case whose root carries a Result with a claim that fails: the
   * claims that fail and the recomputed counts. A verifier that decides on
   * the whole document (Go, Rust) refuses it.
   */
  readonly verified?: Verified;
}

const ALIASES = ["result", "other-1", "other-2"] as const;

async function seal(source: Source): Promise<{
  bundle: Obj;
  ids: Record<string, string>;
}> {
  const records = ALIASES.map((alias) => ({
    capsule_id: alias,
    ...(alias === "result"
      ? {
          references: ["other-1", "other-2"].map((digest) => ({
            type: "agent-action-capsule",
            citation_purpose: "acted_on",
            digest,
          })),
        }
      : {}),
    ...(source.records?.[alias] ?? {}),
  }));
  const disclosures: Obj = {
    result: { agent_input: DOC },
    "other-1": { agent_input: { report: "day 1" } },
    "other-2": { agent_input: { report: "day 2" } },
    ...(source.disclosures ?? {}),
  };
  const sealed = await sealEvidenceBundle({
    root: "result",
    records,
    disclosures,
  });
  return {
    bundle: sealed.bundle,
    ids: { ...sealed.ids },
  };
}

const overlay = (bundle: Obj, id: string): Obj =>
  (bundle.disclosures as Record<string, Obj>)[id]!;
const record = (bundle: Obj, id: string): Obj =>
  (bundle.records as Obj[]).find((r) => r.capsule_id === id)!;
const carrier = (capsule_id: string, member: string, form: string) => ({
  capsule_id,
  member,
  form,
});

const CASES: readonly Case[] = [
  {
    name: "payload-agent-input",
    description: "payload form in agent_input",
    source: {},
    expect: {
      carries: true,
      root: { member: "agent_input", form: "payload", document: DOC },
    },
  },
  {
    name: "payload-agent-output",
    description: "payload form in agent_output beside an ordinary agent_input",
    source: {
      disclosures: { result: { agent_input: PLAIN, agent_output: DOC } },
    },
    expect: {
      carries: true,
      root: { member: "agent_output", form: "payload", document: DOC },
    },
  },
  {
    name: "book-form",
    description:
      "book form: an evidence_result header whose statement is the document",
    source: { disclosures: { result: { agent_input: BOOK } } },
    expect: {
      carries: true,
      root: { member: "agent_input", form: "book", document: DOC },
    },
  },
  ...(
    [
      ["absent", undefined],
      ["null", null],
      ["array", [DOC]],
    ] as const
  ).map(
    ([label, statement]): Case => ({
      name: `book-statement-${label}`,
      description: `book form whose statement is ${label}: the root still carries a Result (descriptor), the gate refuses it`,
      source: {
        disclosures: {
          result: {
            agent_input:
              statement === undefined
                ? header()
                : { record_type: "evidence_result", statement },
          },
        },
      },
      expect: {
        carries: true,
        error: { kind: "statement_missing", capsule_id: "result" },
      },
    }),
  ),
  {
    name: "both-members",
    description: "the root carries a Result in agent_output and agent_input",
    source: {
      disclosures: { result: { agent_input: BOOK, agent_output: DOC } },
    },
    expect: {
      carries: true,
      error: {
        kind: "both_members",
        capsule_id: "result",
        carriers: [
          carrier("result", "agent_output", "payload"),
          carrier("result", "agent_input", "book"),
        ],
      },
    },
  },
  {
    name: "second-payload-carrier",
    description: "another record carries a payload-form Result",
    source: {
      disclosures: { "other-1": { agent_input: PLAIN, agent_output: DOC } },
    },
    expect: {
      carries: true,
      error: {
        kind: "second_carrier",
        capsule_id: "result",
        carriers: [carrier("other-1", "agent_output", "payload")],
      },
    },
  },
  {
    name: "second-book-carrier",
    description: "another record carries a book-form Result",
    source: { disclosures: { "other-2": { agent_input: BOOK } } },
    expect: {
      carries: true,
      error: {
        kind: "second_carrier",
        capsule_id: "result",
        carriers: [carrier("other-2", "agent_input", "book")],
      },
    },
  },
  {
    name: "three-other-carriers",
    description:
      "every other carrier is named, in record order and agent_output first",
    source: {
      disclosures: {
        "other-1": { agent_input: BOOK, agent_output: DOC },
        "other-2": { agent_input: DOC },
      },
    },
    expect: {
      carries: true,
      error: {
        kind: "second_carrier",
        capsule_id: "result",
        carriers: [
          carrier("other-1", "agent_output", "payload"),
          carrier("other-1", "agent_input", "book"),
          carrier("other-2", "agent_input", "payload"),
        ],
      },
    },
  },
  {
    name: "second-carrier-withheld",
    description:
      "another record's Result is committed but withheld: unseen, not a second carrier",
    source: {
      disclosures: { "other-1": { agent_input: PLAIN, agent_output: DOC } },
    },
    after: (bundle, ids) => {
      delete overlay(bundle, ids["other-1"]!).agent_output;
    },
    expect: {
      carries: true,
      root: { member: "agent_input", form: "payload", document: DOC },
    },
  },
  {
    name: "second-carrier-mismatched",
    description:
      "another record's disclosed Result does not match its commitment: not read",
    source: {
      disclosures: { "other-1": { agent_input: PLAIN, agent_output: DOC } },
    },
    after: (bundle, ids) => {
      overlay(bundle, ids["other-1"]!).agent_output = {
        ...DOC,
        note: "swapped",
      };
    },
    expect: {
      carries: true,
      root: { member: "agent_input", form: "payload", document: DOC },
    },
  },
  {
    name: "second-carrier-identity-fails",
    description:
      "another record carries a Result but its identity does not verify: not read",
    source: {
      disclosures: { "other-1": { agent_input: PLAIN, agent_output: DOC } },
    },
    after: (bundle, ids) => {
      record(bundle, ids["other-1"]!).operator = "edited after sealing";
    },
    expect: {
      carries: true,
      root: { member: "agent_input", form: "payload", document: DOC },
    },
  },
  {
    name: "root-withheld",
    description: "the root's Result is committed but withheld",
    source: {},
    after: (bundle, ids) => {
      delete overlay(bundle, ids.result!).agent_input;
    },
    expect: {
      carries: false,
      error: {
        kind: "not_result",
        capsule_id: "result",
        not_result: { reason: "nothing_disclosed" },
      },
    },
  },
  {
    name: "root-mismatched",
    description: "the root's disclosed Result does not match its commitment",
    source: {},
    after: (bundle, ids) => {
      overlay(bundle, ids.result!).agent_input = { ...DOC, note: "swapped" };
    },
    expect: {
      carries: false,
      error: {
        kind: "not_result",
        capsule_id: "result",
        not_result: { reason: "nothing_disclosed" },
      },
    },
  },
  {
    name: "root-other-record-type",
    description:
      "the root's agent_input is a book header of another record_type",
    source: {
      disclosures: {
        result: {
          agent_input: { record_type: "daily_report", statement: DOC },
        },
      },
    },
    expect: {
      carries: false,
      error: {
        kind: "not_result",
        capsule_id: "result",
        not_result: {
          reason: "other_record_type",
          header_member: "agent_input",
          record_type: "daily_report",
        },
      },
    },
  },
  {
    name: "root-other-document",
    description: "the root discloses a document of another family",
    source: {
      disclosures: { result: { agent_input: { spec_version: "x-test/1" } } },
    },
    expect: {
      carries: false,
      error: {
        kind: "not_result",
        capsule_id: "result",
        not_result: {
          reason: "other_document",
          member: "agent_input",
          spec_version: "x-test/1",
        },
      },
    },
  },
  {
    name: "root-no-carrier",
    description: "the root discloses an ordinary input",
    source: { disclosures: { result: { agent_input: PLAIN } } },
    expect: {
      carries: false,
      error: {
        kind: "not_result",
        capsule_id: "result",
        not_result: { reason: "no_carrier" },
      },
    },
  },
  {
    name: "book-header-in-agent-output",
    description: "a book header carries a Result only in agent_input",
    source: {
      disclosures: { result: { agent_input: PLAIN, agent_output: BOOK } },
    },
    expect: {
      carries: false,
      error: {
        kind: "not_result",
        capsule_id: "result",
        not_result: { reason: "no_carrier" },
      },
    },
  },
  {
    name: "inline-root-book-lookalike",
    description: `a record carrying its own header in ${RECORD_HEADER_MEMBER} discloses its own agent_input, so an evidence_result-shaped agent_input there is not a book-form Result`,
    source: {
      records: { result: { [RECORD_HEADER_MEMBER]: INLINE } },
      disclosures: { result: { agent_input: BOOK } },
    },
    expect: {
      carries: false,
      error: {
        kind: "not_result",
        capsule_id: "result",
        not_result: {
          reason: "other_record_type",
          header_member: RECORD_HEADER_MEMBER,
          record_type: "published_capsule",
        },
      },
    },
  },
  {
    name: "inline-root-payload",
    description:
      "an inline-header record whose disclosed agent_input is a payload-form Result",
    source: { records: { result: { [RECORD_HEADER_MEMBER]: INLINE } } },
    expect: {
      carries: true,
      root: { member: "agent_input", form: "payload", document: DOC },
    },
  },
  {
    name: "inline-other-book-lookalike",
    description:
      "an inline-header record elsewhere with an evidence_result-shaped agent_input is not a second carrier",
    source: {
      records: { "other-1": { [RECORD_HEADER_MEMBER]: INLINE } },
      disclosures: { "other-1": { agent_input: BOOK } },
    },
    expect: {
      carries: true,
      root: { member: "agent_input", form: "payload", document: DOC },
    },
  },
  {
    name: "root-not-supplied",
    description: "no record carries the root id",
    source: {},
    after: (bundle) => {
      bundle.root = ABSENT_ID;
    },
    expect: {
      carries: false,
      error: { kind: "root_not_supplied", capsule_id: ABSENT_ID },
    },
  },
  {
    name: "root-identity-fails",
    description: "the root record is supplied but its identity does not verify",
    source: {},
    after: (bundle, ids) => {
      record(bundle, ids.result!).operator = "edited after sealing";
    },
    expect: {
      carries: false,
      error: { kind: "root_failed_verification", capsule_id: "result" },
    },
  },
  {
    name: "statement-missing-and-second-carrier",
    description:
      "a second carrier is refused before a missing statement (the order of the checks)",
    source: {
      disclosures: {
        result: { agent_input: header() },
        "other-1": { agent_input: PLAIN, agent_output: DOC },
      },
    },
    expect: {
      carries: true,
      error: {
        kind: "second_carrier",
        capsule_id: "result",
        carriers: [carrier("other-1", "agent_output", "payload")],
      },
    },
  },
  {
    name: "bundle-malformed",
    description: "disclosures is not an object",
    source: {},
    after: (bundle) => {
      bundle.disclosures = [];
    },
    expect: { carries: false, error: { kind: "bundle_malformed" } },
  },
  {
    name: "inline-header-null",
    description: `presence of ${RECORD_HEADER_MEMBER}, not its shape, makes a record inline; a null header has no record_type`,
    source: {
      records: { result: { [RECORD_HEADER_MEMBER]: null } },
      disclosures: { result: { agent_input: PLAIN } },
    },
    expect: {
      carries: false,
      error: {
        kind: "not_result",
        capsule_id: "result",
        not_result: {
          reason: "other_record_type",
          header_member: RECORD_HEADER_MEMBER,
        },
      },
    },
  },
  {
    name: "inline-header-empty-record-type",
    description: "an empty record_type reads as none",
    source: {
      records: { result: { [RECORD_HEADER_MEMBER]: { record_type: "" } } },
      disclosures: { result: { agent_input: PLAIN } },
    },
    expect: {
      carries: false,
      error: {
        kind: "not_result",
        capsule_id: "result",
        not_result: {
          reason: "other_record_type",
          header_member: RECORD_HEADER_MEMBER,
        },
      },
    },
  },
  {
    name: "root-header-empty-record-type",
    description:
      "an agent_input header with an empty record_type is a header of no type",
    source: { disclosures: { result: { agent_input: { record_type: "" } } } },
    expect: {
      carries: false,
      error: {
        kind: "not_result",
        capsule_id: "result",
        not_result: {
          reason: "other_record_type",
          header_member: "agent_input",
        },
      },
    },
  },
  {
    name: "root-absent",
    description: "the bundle names no root",
    source: {},
    after: (bundle) => {
      delete bundle.root;
    },
    expect: { carries: false, error: { kind: "root_not_supplied" } },
  },
  {
    name: "root-empty-id",
    description:
      "an empty root id names a supplied record whose identity cannot verify",
    source: {},
    after: (bundle) => {
      bundle.root = "";
      (bundle.records as Obj[]).push({ capsule_id: "" });
    },
    expect: { carries: false, error: { kind: "root_failed_verification" } },
  },
  ...([true, false] as const).map(
    (first): Case => ({
      name: `duplicate-root-forged-${first ? "first" : "last"}`,
      description: `a copy of the root under its capsule_id that fails verification, listed ${first ? "before" : "after"} the genuine record and claiming an inline header, is never read`,
      source: { disclosures: { result: { agent_input: BOOK } } },
      after: (bundle, ids) => forgeInline(bundle, ids.result!, first),
      expect: {
        carries: true,
        root: { member: "agent_input", form: "book", document: DOC },
      },
    }),
  ),
  {
    name: "duplicate-other-forged-first",
    description:
      "a forged inline copy listed before another record cannot hide that record's book-form Result",
    source: { disclosures: { "other-2": { agent_input: BOOK } } },
    after: (bundle, ids) => forgeInline(bundle, ids["other-2"]!, true),
    expect: {
      carries: true,
      error: {
        kind: "second_carrier",
        capsule_id: "result",
        carriers: [carrier("other-2", "agent_input", "book")],
      },
    },
  },
  ...(
    [
      [
        "reconcile-tally-missing",
        "a reconcile claim without its unresolved tally, stated SATISFIED and met: its sufficiency cannot be recomputed, so the claim fails",
        (claim: Obj) =>
          delete ((claim.reconcile as Obj).tallies as Obj).unresolved,
        "sufficiency",
      ],
      [
        "reconcile-type-removed",
        "a reconcile body on a claim without its type, stated SATISFIED and met over tallies that give UNKNOWN: the claim fails",
        (claim: Obj) => delete claim.type,
        "sufficiency",
      ],
      [
        "reconcile-type-unknown",
        "a reconcile body on a claim of a misspelt type, stated SATISFIED and met over tallies that give UNKNOWN: the claim is judged by its body and fails",
        (claim: Obj) => (claim.type = "reconcilation"),
        "sufficiency",
      ],
      [
        "close-contested-met",
        "a CONTESTED close claim stated met, over a Close the bundle does not hold: a contested Close is never met, so the claim fails",
        (claim: Obj) => asClose(claim, { close_state: "CONTESTED" }),
        "close_state",
      ],
      [
        "close-agreed-no-peer",
        "an AGREED close claim that names no peer, over a Close the bundle does not hold: the claim fails",
        (claim: Obj) => {
          asClose(claim, { close_state: "AGREED" });
          delete (claim.close as Obj).peer;
        },
        "close_state",
      ],
    ] as const
  ).map(([name, description, edit, on]): Case => {
    const document = withFailing(edit);
    return {
      name,
      description,
      source: { disclosures: { result: { agent_input: document } } },
      expect: {
        carries: true,
        root: { member: "agent_input", form: "payload", document },
      },
      verified: oneFailed(on),
    };
  }),
];

/** Add a copy of record `id` claiming an inline header (so it fails verification). */
function forgeInline(bundle: Obj, id: string, first: boolean): void {
  const records = bundle.records as Obj[];
  const forged = { ...record(bundle, id), [RECORD_HEADER_MEMBER]: INLINE };
  if (first) records.unshift(forged);
  else records.push(forged);
}

/** Replace aliases with sealed ids in an expectation. */
function resolve(
  value: unknown,
  ids: Readonly<Record<string, string>>,
): unknown {
  if (typeof value === "string") return ids[value] ?? value;
  if (Array.isArray(value)) return value.map((item) => resolve(item, ids));
  if (value !== null && typeof value === "object")
    return Object.fromEntries(
      Object.entries(value).map(([key, item]) => [key, resolve(item, ids)]),
    );
  return value;
}

async function generate(): Promise<string> {
  const cases = [];
  for (const entry of CASES) {
    const { bundle, ids } = await seal(entry.source);
    entry.after?.(bundle, ids);
    const expected = resolve(entry.expect, {
      result: ids.result!,
      "other-1": ids["other-1"]!,
      "other-2": ids["other-2"]!,
    }) as Obj;
    if (isObj(expected.root))
      expected.root = { capsule_id: ids.result, ...expected.root };
    cases.push({
      name: entry.name,
      description: entry.description,
      bundle,
      expect: expected,
      ...(entry.verified === undefined ? {} : { verified: entry.verified }),
    });
  }
  return `${JSON.stringify({ gate: "Result-root gate (go/evidenceresult RootOf, CarriesResult; ts/src/result-root-gate.ts)", cases }, null, 2)}\n`;
}

const isObj = (value: unknown): value is Obj =>
  value !== null && typeof value === "object" && !Array.isArray(value);

function manifest(cases: string): string {
  const count = (JSON.parse(cases) as { cases: unknown[] }).cases.length;
  return `${JSON.stringify(
    {
      contract:
        "ts/docs/result-root.md (Two carriers of the root; One headline document per root)",
      provenance: "reference-derived",
      generator: "ts/test/result-root-go-parity.test.ts",
      normative_for: [
        "go/evidenceresult/root.go",
        "ts/src/result-root-gate.ts",
      ],
      files: [{ path: "cases.json", sha256: sha256(cases), count }],
    },
    null,
    2,
  )}\n`;
}

function checksums(): string {
  const lines = readdirSync(DIR)
    .filter((name) => name !== "SHA256SUMS")
    .sort()
    .map((name) => `${sha256(readFileSync(resolvePath(DIR, name)))}  ${name}`);
  return `${lines.join("\n")}\n`;
}

/** The TS gate's answer for one bundle, in the vectors' wire shape. */
async function decide(bundle: Obj): Promise<Obj> {
  const context = await verifiedBundleContext(bundle);
  const carries = rootCarriesResult(context);
  try {
    const root = resultRootGate(context);
    return {
      carries,
      root: {
        capsule_id: root.record.capsule_id,
        member: root.member,
        form: root.form,
        document: root.document,
      },
    };
  } catch (error) {
    if (!(error instanceof RootGateError)) throw error;
    const out: Obj = { kind: error.kind };
    if (error.capsuleId !== undefined && error.capsuleId !== "")
      out.capsule_id = error.capsuleId;
    if (error.notResult !== undefined) {
      const n = error.notResult;
      out.not_result = {
        reason: n.reason,
        ...(n.headerMember === undefined
          ? {}
          : { header_member: n.headerMember }),
        ...(n.recordType === undefined ? {} : { record_type: n.recordType }),
        ...(n.member === undefined ? {} : { member: n.member }),
        ...(n.specVersion === undefined ? {} : { spec_version: n.specVersion }),
      };
    }
    if (error.carriers !== undefined)
      out.carriers = error.carriers.map((c) =>
        carrier(c.capsuleId, c.member, c.form),
      );
    return { carries, error: out };
  }
}

// Generated once: the writer, the corpus check and every case below read
// these same cases.
const GENERATED = await generate();
if (process.env.AAC_WRITE_VECTORS === "1") {
  mkdirSync(DIR, { recursive: true });
  writeFileSync(resolvePath(DIR, "cases.json"), GENERATED);
  writeFileSync(resolvePath(DIR, "manifest.json"), manifest(GENERATED));
  writeFileSync(resolvePath(DIR, "SHA256SUMS"), checksums());
}
const corpus = (
  JSON.parse(GENERATED) as {
    cases: {
      name: string;
      bundle: Obj;
      expect: Obj;
      verified?: Verified;
    }[];
  }
).cases;

describe("vectors/result-root", () => {
  it("the committed corpus is exactly what the generator writes", () => {
    const cases = GENERATED;
    const files = { "cases.json": cases, "manifest.json": manifest(cases) };
    for (const [name, text] of Object.entries(files))
      expect(readFileSync(resolvePath(DIR, name), "utf8"), name).toBe(text);
    expect(readFileSync(resolvePath(DIR, "SHA256SUMS"), "utf8")).toBe(
      checksums(),
    );
  });

  it.skipIf(process.env.AAC_WRITE_VECTORS === "1")(
    "the top-level index lists the corpus",
    () => {
      const top = readFileSync(resolvePath(VECTORS, "SHA256SUMS"), "utf8");
      for (const name of readdirSync(DIR).filter((n) => n !== "SHA256SUMS"))
        expect(top).toContain(
          `${sha256(readFileSync(resolvePath(DIR, name)))}  result-root/${name}`,
        );
      const index = JSON.parse(
        readFileSync(resolvePath(VECTORS, "manifest.json"), "utf8"),
      ) as { corpora: Record<string, string> };
      expect(index.corpora.result_root).toBe("result-root/manifest.json");
    },
  );

  it.each(corpus.map((c) => [c.name, c] as const))(
    "%s: the TypeScript gate decides as the vector says",
    async (_name, c) => {
      expect(await decide(c.bundle)).toEqual(c.expect);
    },
  );

  it.each(
    corpus.filter((c) => c.verified !== undefined).map((c) => [c.name, c]),
  )("%s: the claim fails and is counted under failed", async (_name, c) => {
    const { bundle, verified } = c as (typeof corpus)[number];
    const result = await buildResultRoot(bundle);
    expect({
      failed_claims: result.claims
        .filter((claim) => claim.failed)
        .map((claim) => ({ id: claim.id, failed_on: claim.failedOn })),
      bucket_counts: {
        met: result.bucketCounts.met,
        not_met: result.bucketCounts.notMet,
        not_evaluable: result.bucketCounts.notEvaluable,
        failed: result.bucketCounts.failed,
      },
    }).toEqual(verified);
  });

  it("the mutated cases reach the verifier branch they name", async () => {
    const byName = new Map(corpus.map((c) => [c.name, c]));
    const statusOf = async (name: string, alias: "root" | "other") => {
      const c = byName.get(name)!;
      const context = await verifiedBundleContext(c.bundle);
      const records = c.bundle.records as Obj[];
      const id =
        alias === "root"
          ? (c.bundle.root as string)
          : (records[1]!.capsule_id as string);
      return context.verification.capsuleResults[id]?.ok;
    };
    expect(await statusOf("root-identity-fails", "root")).toBe(false);
    expect(await statusOf("second-carrier-identity-fails", "other")).toBe(
      false,
    );
    const disclosure = async (name: string, index: number, member: string) => {
      const c = byName.get(name)!;
      const context = await verifiedBundleContext(c.bundle);
      const id = (c.bundle.records as Obj[])[index]!.capsule_id as string;
      return context.verification.disclosures.find(
        (d) => d.capsuleId === id && d.member === member,
      )?.status;
    };
    expect(await disclosure("root-withheld", 0, "agent_input")).toBe(
      "withheld",
    );
    expect(await disclosure("root-mismatched", 0, "agent_input")).toBe(
      "disclosure_mismatch",
    );
    expect(await disclosure("second-carrier-withheld", 1, "agent_output")).toBe(
      "withheld",
    );
    expect(
      await disclosure("second-carrier-mismatched", 1, "agent_output"),
    ).toBe("disclosure_mismatch");
  });
  // A forged copy before the genuine record fails as record_identity_invalid,
  // one after it as record_duplicate; either way the graph claim fails.
  it("a forged duplicate fails on its own while the genuine record verifies", async () => {
    for (const name of [
      "duplicate-root-forged-first",
      "duplicate-root-forged-last",
      "duplicate-other-forged-first",
    ]) {
      const c = corpus.find((entry) => entry.name === name)!;
      const context = await verifiedBundleContext(c.bundle);
      expect(context.verification.graphClosure.findings, name).toEqual(
        expect.arrayContaining([
          expect.stringMatching(/^record_(duplicate|identity_invalid):/u),
        ]),
      );
      // the context indexes the instance that verified: no inline header
      for (const record of context.records)
        expect(Object.hasOwn(record, RECORD_HEADER_MEMBER), name).toBe(false);
    }
  });
});

describe("the public entry points follow the gate", () => {
  const fixture = (): Obj =>
    JSON.parse(
      readFileSync(
        resolvePath(
          process.cwd(),
          "test",
          "testdata",
          "result-root-bundle.json",
        ),
        "utf8",
      ),
    ) as Obj;
  const rootDisclosure = (source: Obj): Obj =>
    (source.disclosures as Record<string, Obj>).result!;
  const withInline = (source: Obj): Obj => {
    const records = source.records as Obj[];
    records[0] = { ...records[0], [RECORD_HEADER_MEMBER]: INLINE };
    return source;
  };

  it("an inline-header root with a payload-form Result builds", async () => {
    const { bundle } = await sealEvidenceBundle(withInline(fixture()));
    expect(await isResultRoot(bundle)).toBe(true);
    const root = await buildResultRoot(bundle);
    expect(root.form).toBe("payload");
  });

  it("an inline-header root whose agent_input looks like an evidence_result header is not a Result", async () => {
    const source = withInline(fixture());
    const disclosure = rootDisclosure(source);
    disclosure.agent_input = {
      record_type: "evidence_result",
      statement: disclosure.agent_input,
    };
    const { bundle } = await sealEvidenceBundle(source);
    expect(await isResultRoot(bundle)).toBe(false);
    const refusal = buildResultRoot(bundle);
    await expect(refusal).rejects.toThrow(EvidenceGraphError);
    await expect(refusal).rejects.toThrow(
      /root is not a Result v0: evidence_record_header is a book record header of record_type "published_capsule"/u,
    );
  });

  it("an inline header with no record_type is named as such", async () => {
    for (const name of [
      "inline-header-null",
      "inline-header-empty-record-type",
    ])
      await expect(
        buildResultRoot(corpus.find((entry) => entry.name === name)!.bundle),
        name,
      ).rejects.toThrow(
        /root is not a Result v0: evidence_record_header is a book record header with no record_type, not "evidence_result"/u,
      );
  });

  it("a malformed bundle is refused by the gate", async () => {
    const { bundle } = await sealEvidenceBundle(fixture());
    bundle.disclosures = [];
    expect(await isResultRoot(bundle)).toBe(false);
    await expect(buildResultRoot(bundle)).rejects.toThrow(
      /^bundle must contain a records array, and disclosures must be an object when present$/u,
    );
  });
});
