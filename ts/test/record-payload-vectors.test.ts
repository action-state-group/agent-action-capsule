// vectors/evidence-request/record-payload.json and checkpoint-forms.json
// against verifyRecordPayloadReply: whole replies, each with its outcome and,
// when it is invalid, the first step that fails. Go, Python and Rust read the
// same files. A case that reaches an ML-DSA check this runtime cannot make
// (AAC_REQUIRE_MLDSA=1 forbids that) must be step 10, NOT_CHECKED.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import * as api from "../src/index.js";
import { probeMlDsa } from "../src/json.js";
import {
  RecordPayloadError,
  verifyRecordPayloadReply,
  type RecordPayloadCheck,
} from "../src/record-payload.js";

interface Octets {
  media_type: string;
  octets_text?: string;
  octets_hex?: string;
}
interface Case {
  id: string;
  inputs: {
    request: Octets;
    reply: Octets;
    responder: string;
    log_keys: {
      iss: string;
      sub: string;
      kid: string;
      alg?: number;
      public_key?: string;
    }[];
    anchor: string;
    held_header?: unknown;
  };
  expect: {
    outcome: "payload" | "refusal" | "invalid";
    payload_hex?: string;
    reason?: string;
    step?: string;
    anchor_inclusion?: string;
  };
}
const hex = (value: string): Uint8Array =>
  Uint8Array.from(Buffer.from(value, "hex"));
const octets = (m: Octets): Uint8Array =>
  m.octets_text === undefined
    ? hex(m.octets_hex!)
    : new TextEncoder().encode(m.octets_text);
const load = (file: string): { count: number; cases: Case[] } =>
  JSON.parse(
    readFileSync(
      resolve(
        import.meta.dirname,
        "..",
        "..",
        "vectors",
        "evidence-request",
        file,
      ),
      "utf8",
    ),
  ) as { count: number; cases: Case[] };

function inputs(c: Case): RecordPayloadCheck {
  const { request, responder, log_keys, anchor, held_header } = c.inputs;
  return {
    request: octets(request),
    binding: request.media_type === "application/cbor" ? "cbor" : "json",
    responder,
    logKeys: log_keys.map(({ iss, sub, kid, public_key }) => ({
      iss,
      sub,
      kid,
      ...(public_key === undefined ? {} : { publicKey: hex(public_key) }),
    })),
    anchorDigest: anchor,
    ...(held_header === undefined ? {} : { heldHeader: held_header }),
  };
}

async function outcome(
  check: RecordPayloadCheck,
  reply: Uint8Array,
): Promise<Case["expect"]> {
  try {
    const answer = await verifyRecordPayloadReply(check, reply);
    return answer.kind === "payload"
      ? {
          outcome: "payload",
          payload_hex: Buffer.from(answer.payload).toString("hex"),
        }
      : { outcome: "refusal", reason: answer.reason };
  } catch (error) {
    if (!(error instanceof RecordPayloadError)) throw error;
    return {
      outcome: "invalid",
      step: error.step,
      ...(error.anchorInclusion === undefined
        ? {}
        : { anchor_inclusion: error.anchorInclusion }),
    };
  }
}

const canVerify = await probeMlDsa();
const strict = process.env.AAC_REQUIRE_MLDSA === "1";

describe.each(["record-payload.json", "checkpoint-forms.json"])(
  "%s",
  (file) => {
    const corpus = load(file);
    it("has the cases it counts", () => {
      expect(corpus.cases.length).toBeGreaterThan(0);
      expect(corpus.cases).toHaveLength(corpus.count);
    });
    it.each(corpus.cases.map((c) => [c.id, c] as const))("%s", async (_, c) => {
      const got = await outcome(inputs(c), octets(c.inputs.reply));
      const mlDsa = c.inputs.log_keys.some(
        ({ alg }) => alg === -49 || alg === -50,
      );
      if (mlDsa && !canVerify && !strict)
        expect(got).toEqual({
          outcome: "invalid",
          step: "step 10",
          anchor_inclusion: "NOT_CHECKED",
        });
      else expect(got).toEqual(c.expect);
    });
  },
);

describe("verifyRecordPayloadReply", () => {
  const cases = load("record-payload.json").cases;
  const of = (id: string): Case => cases.find((c) => c.id === id)!;

  it("is exported, and its log material reader is not", () => {
    expect(api).toHaveProperty("verifyRecordPayloadReply");
    expect(api).not.toHaveProperty("readCheckpoint");
  });

  it("refuses a CBOR request that is not deterministic", async () => {
    const c = of("granted-cbor");
    const check = inputs(c);
    // The map head's count in a longer form than its shortest.
    const long = Uint8Array.of(
      0xb8,
      check.request[0]! & 0x1f,
      ...check.request.slice(1),
    );
    expect(
      await outcome({ ...check, request: long }, octets(c.inputs.reply)),
    ).toEqual({ outcome: "invalid", step: "request" });
  });

  it("refuses a held header that is not one, and a request for another pin", async () => {
    const c = of("granted-held-header");
    const reply = octets(c.inputs.reply);
    for (const heldHeader of [null, [], "x", { n: -1 }, { n: 1.5 }])
      expect(await outcome({ ...inputs(c), heldHeader }, reply)).toEqual({
        outcome: "invalid",
        step: "held header",
      });
    expect(
      await outcome({ ...inputs(c), anchorDigest: "ab".repeat(32) }, reply),
    ).toEqual({ outcome: "invalid", step: "request" });
  });

  it("trusts no log key when given none", async () => {
    const c = of("granted-header-committed");
    expect(
      await outcome({ ...inputs(c), logKeys: [] }, octets(c.inputs.reply)),
    ).toEqual({
      outcome: "invalid",
      step: "step 9",
      anchor_inclusion: "FAIL",
    });
  });
});
