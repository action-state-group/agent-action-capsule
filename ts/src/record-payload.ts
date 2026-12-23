// The requester's check of a whole record_payload/1 reply (ER -05 "The Record
// Payload"; spec/interop-profile-v3.md §6.2.3): the payload the record's one
// header commits, or the responder's signed refusal. Go's
// VerifyRecordPayloadReply, Python's verify_record_payload_reply and Rust's
// verify_record_payload_reply make the same checks, over the same vectors
// (vectors/evidence-request/record-payload.json and checkpoint-forms.json).

import { decodeCose } from "./cll-checkpoint.js";
import {
  CborMap,
  CborSimple,
  CborTag,
  decodeFrameItem,
  type CborValue,
} from "./cose-receipt.js";
import {
  ALG_EDDSA,
  ALGORITHMS,
  ALG_ED25519,
  coseKeyThumbprint,
  CRV_ED25519,
  KTY_OKP,
  SignatureNotChecked,
  verifyWithKeyChecked,
  type CoseKey,
} from "./cosekey.js";
import { strictEd25519 } from "./ed25519-strict.js";
import {
  coseKeyFor,
  inclusionFailure,
  isRfc3339,
  lowerHex,
  ownConsistencyFailure,
  readCheckpoint,
  sigStructure,
  toHex,
  type Checkpoint,
} from "./interop-cll.js";
import {
  decodeStrictJson,
  isHex64,
  jcs,
  JsonNumber,
  setMember,
  type ParsedJson,
} from "./json.js";
import { MAX_NESTING_DEPTH } from "./nesting.js";
import { concat, equalBytes } from "./producer-envelope-wire.js";
import { sha256 } from "./sha256.js";

/** The derivation whose artifact is the payload a record's header commits. */
export const DERIVATION_RECORD_PAYLOAD = "record_payload/1";
/** The interop profile a `record_payload/1` request names here. */
export const RECORD_PAYLOAD_PROFILE = "evidence-interop/3";

/** A checkpoint key the requester accepts, for one log issuer and stream. */
export interface RecordPayloadLogKey {
  readonly iss: string;
  readonly sub: string;
  /** The key identifier a checkpoint names, lowercase hex. */
  readonly kid: string;
  /**
   * The raw public key. An Ed25519 `kid` is the key itself, so only an ML-DSA
   * key, whose `kid` is its COSE Key Thumbprint, must give it.
   */
  readonly publicKey?: Uint8Array;
}

/** What a requester holds when a reply arrives, each value obtained independently of the reply. */
export interface RecordPayloadCheck {
  /** The request's octets exactly as sent. */
  readonly request: Uint8Array;
  /** The binding of both messages; `json` when absent. */
  readonly binding?: "json" | "cbor";
  /** The responder's Ed25519 key as pinned, lowercase hex. */
  readonly responder: string;
  /** The checkpoint keys accepted; none trusts nothing. */
  readonly logKeys: readonly RecordPayloadLogKey[];
  /** The checkpoint digest the request pinned, lowercase hex. */
  readonly anchorDigest: string;
  /** The record's header as a JSON value, when the requester holds it independently, for example from a page it verified. */
  readonly heldHeader?: unknown;
}

/** A verified answer. */
export type RecordPayloadAnswer =
  | {
      readonly kind: "payload";
      /** The payload the record commits, possibly of zero octets. */
      readonly payload: Uint8Array;
    }
  | {
      readonly kind: "refusal";
      /** The registered reason the responder signed. */
      readonly reason: string;
    };

export type AnchorInclusionStatus =
  | "FAIL"
  | "NOT_CHECKED"
  | "NOT_PRESENT"
  | "INCONCLUSIVE";

/** Why a reply is not accepted. A reply that fails a check is never a refusal. */
export class RecordPayloadError extends Error {
  public constructor(
    /**
     * The first check that failed: `request` (the request does not ask this
     * question with that pin), `held header`, `refusal`, `envelope`, a
     * `step N` of the profile's §6.2.1, or `record_payload/1` (§6.2.3).
     */
    public readonly step: string,
    detail: string,
    /** The §7.1 status of `anchor_inclusion`, when the envelope verified. */
    public readonly anchorInclusion?: AnchorInclusionStatus,
  ) {
    super(
      anchorInclusion === undefined
        ? `${step}: ${detail}`
        : `anchor_inclusion is ${anchorInclusion}: ${step}: ${detail}`,
    );
    this.name = "RecordPayloadError";
  }
}

const REFUSAL_REASONS = new Set([
  "not_authorized",
  "no_such_subject",
  "coverage_unsatisfiable",
  "derivation_unsupported",
  "policy_declined",
  "deadline_unmet",
  "request_malformed",
  "retention_expired",
  "capacity_exceeded",
  "request_unauthenticated",
]);

const CHECKPOINT = "cll-checkpoint";
const INCLUSION = "cll-inclusion-proof";
const PREIMAGE = "record-preimage";
const HEADER = "record-header";
const KINDS = [CHECKPOINT, INCLUSION, PREIMAGE, HEADER];
/** The Capsule member that carries the record's Evidence Layer header itself. */
const RECORD_HEADER_MEMBER = "evidence_record_header";

// --- messages in the profile's data model (§5.2) ------------------------------

/** A received value no defined member accepts: a number or tag outside the data model. Kept, so an unknown member may hold one. */
class Outside {}
const OUTSIDE = new Outside();

type Model =
  | null
  | boolean
  | string
  | number
  | Uint8Array
  | Outside
  | Model[]
  | { [key: string]: Model };
type Fields = Record<string, Model>;

const isMap = (v: unknown): v is Fields =>
  v !== null &&
  typeof v === "object" &&
  !Array.isArray(v) &&
  !(v instanceof Uint8Array) &&
  !(v instanceof Outside);
const has = (fields: object, name: string): boolean =>
  Object.prototype.hasOwnProperty.call(fields, name);
const get = (fields: Fields, name: string): Model | undefined =>
  has(fields, name) ? fields[name] : undefined;
const isUint = (v: unknown): v is number =>
  typeof v === "number" && Number.isSafeInteger(v) && v >= 0;

function fromJson(value: ParsedJson): Model {
  if (value instanceof JsonNumber) {
    // A number no double holds is not one JSON readers agree on.
    if (!Number.isFinite(Number(value.raw)))
      throw new SyntaxError("a JSON number is out of range");
    const number = /^\d+$/u.test(value.raw) ? Number(value.raw) : NaN;
    return Number.isSafeInteger(number) ? number : OUTSIDE;
  }
  if (Array.isArray(value)) return value.map(fromJson);
  if (value === null || typeof value !== "object") return value;
  const out: Fields = {};
  for (const [key, inner] of Object.entries(value))
    setMember(out, key, fromJson(inner));
  return out;
}

function fromCbor(value: CborValue, depth: number): Model {
  if (
    value === undefined ||
    typeof value === "number" ||
    value instanceof CborSimple
  )
    throw new SyntaxError("a float or a simple value");
  if (typeof value === "bigint")
    return value >= 0n && value <= BigInt(Number.MAX_SAFE_INTEGER)
      ? Number(value)
      : OUTSIDE;
  if (
    value === null ||
    typeof value !== "object" ||
    value instanceof Uint8Array
  )
    return value;
  if (depth >= MAX_NESTING_DEPTH) throw new SyntaxError("nesting too deep");
  if (value instanceof CborTag) {
    fromCbor(value.value, depth + 1);
    return OUTSIDE;
  }
  if (value instanceof CborMap) {
    const out: Fields = {};
    let textKeys = true;
    for (const [key, inner] of value.entries) {
      const item = fromCbor(inner, depth + 1);
      if (typeof key === "string") setMember(out, key, item);
      else if (typeof key === "bigint" || key instanceof Uint8Array)
        textKeys = false;
      else throw new SyntaxError("a map key that is not a scalar");
    }
    return textKeys ? out : OUTSIDE;
  }
  return (value as readonly CborValue[]).map((v) => fromCbor(v, depth + 1));
}

/** The message map in `binding`. Throws when it is not one. */
function readMessage(octets: Uint8Array, binding: "json" | "cbor"): Fields {
  const value =
    binding === "json"
      ? fromJson(decodeStrictJson(octets))
      : fromCbor(decodeFrameItem(octets), 0);
  if (!isMap(value)) throw new SyntaxError("the message is not a map");
  return value;
}

const text = new TextEncoder();

function head(major: number, argument: number): Uint8Array {
  if (argument < 24) return Uint8Array.of((major << 5) | argument);
  const [info, width] =
    argument < 0x100
      ? [24, 1]
      : argument < 0x10000
        ? [25, 2]
        : argument < 0x100000000
          ? [26, 4]
          : [27, 8];
  const out = new Uint8Array(1 + width);
  out[0] = (major << 5) | info;
  for (let i = width, rest = BigInt(argument); i > 0; i--, rest >>= 8n)
    out[i] = Number(rest & 0xffn);
  return out;
}

const compareBytes = (a: Uint8Array, b: Uint8Array): number => {
  for (let i = 0; i < a.length && i < b.length; i++)
    if (a[i] !== b[i]) return a[i]! - b[i]!;
  return a.length - b.length;
};

/** Core deterministic CBOR of a request's data model. Throws for a value outside it. */
function encodeRequest(value: Model): Uint8Array {
  if (value === null) return Uint8Array.of(0xf6);
  if (typeof value === "boolean") return Uint8Array.of(value ? 0xf5 : 0xf4);
  if (typeof value === "number") return head(0, value);
  if (typeof value === "string") {
    const octets = text.encode(value);
    return concat(head(3, octets.length), octets);
  }
  if (Array.isArray(value))
    return concat(head(4, value.length), ...value.map(encodeRequest));
  if (!isMap(value)) throw new SyntaxError("outside the request data model");
  const entries = Object.entries(value)
    .map(([k, v]) => [encodeRequest(k), encodeRequest(v)] as const)
    .sort(([a], [b]) => compareBytes(a, b));
  return concat(head(5, entries.length), ...entries.flat());
}

/** ER's UTC time: upper-case T and Z, at most nine fraction digits, no leap second. */
function isUtc(value: unknown): boolean {
  if (typeof value !== "string") return false;
  const m = /^(\d{4})(-\d\d-\d\dT\d\d:\d\d:)([0-5]\d)(\.\d{1,9})?Z$/u.exec(
    value,
  );
  // Year 0000 is a leap year, as 2000 is; the calendar check starts at 0001.
  return (
    m !== null &&
    isRfc3339(`${m[1] === "0000" ? "2000" : m[1]!}${m[2]!}${m[3]!}Z`)
  );
}

/** The profile's time form, `YYYY-MM-DDTHH:MM:SSZ`, naming a real instant. */
const isProfileTime = (value: unknown): boolean =>
  typeof value === "string" &&
  /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/u.test(value) &&
  isRfc3339(value);

/** The RFC 3339 time `value` in UTC with its fraction dropped, in the profile's form. */
function toProfileTime(value: string): string {
  const m =
    /^(\d{4})-(\d\d)-(\d\d).(\d\d):(\d\d):(\d\d)(?:\.\d+)?(?:[Zz]|([+-])(\d\d):(\d\d))$/u.exec(
      value,
    );
  if (m === null) return "";
  const [year, month, day, hour, minute, second] = m.slice(1, 7).map(Number);
  const offset =
    m[7] === undefined
      ? 0
      : (m[7] === "+" ? 1 : -1) * (60 * Number(m[8]) + Number(m[9]));
  const at = new Date(0);
  at.setUTCFullYear(year!, month! - 1, day);
  at.setUTCHours(hour!, minute! - offset, second);
  return `${at.toISOString().slice(0, 19)}Z`;
}

// --- signatures ---------------------------------------------------------------

/**
 * Whether `signature` over `message` verifies under `key` for `alg`, Ed25519
 * strictly. Throws SignatureNotChecked when this runtime has no verifier.
 */
async function verifies(
  key: CoseKey,
  alg: number,
  message: Uint8Array,
  signature: Uint8Array,
): Promise<boolean> {
  if (key.kty === KTY_OKP && !strictEd25519(key.pub, signature)) return false;
  return (await verifyWithKeyChecked(key, alg, message, signature)).valid;
}

/** Whether `sig` is a strict Ed25519 signature by `keyHex` over the JCS of `members`. */
async function signedBy(
  keyHex: string,
  sig: Model | undefined,
  members: Fields,
): Promise<boolean> {
  const pub = lowerHex(keyHex);
  const signature = lowerHex(sig);
  if (pub === undefined || signature === undefined) return false;
  const key = { kty: KTY_OKP, alg: 0, crv: CRV_ED25519, pub };
  return verifies(key, ALG_EDDSA, jcs(members), signature);
}

/** `fields` limited to `names`, in the members that are present. */
function only(fields: Fields, names: readonly string[]): Fields {
  const out: Fields = {};
  for (const name of names)
    if (has(fields, name)) setMember<Model>(out, name, fields[name]!);
  return out;
}

// --- the messages -------------------------------------------------------------

/** The record digest a well-formed `record_payload/1` request pinning `anchor` asks about. */
function askedRecord(
  octets: Uint8Array,
  binding: "json" | "cbor",
  anchor: string,
): string | undefined {
  let request: Fields;
  try {
    request = readMessage(octets, binding);
    if (binding === "cbor" && !equalBytes(encodeRequest(request), octets))
      return undefined;
  } catch {
    return undefined;
  }
  const subject = get(request, "subject");
  const coverage = get(request, "coverage");
  if (!isMap(subject) || Object.keys(subject).length !== 1) return undefined;
  const record = get(subject, "record");
  const optionalText = (name: string): boolean =>
    !has(request, name) || typeof request[name] === "string";
  return isHex64(record) &&
    isHex64(anchor) &&
    isMap(coverage) &&
    get(coverage, "expected_pin") === anchor &&
    !has(coverage, "min_freshness") &&
    get(request, "derivation") === DERIVATION_RECORD_PAYLOAD &&
    get(request, "profile") === RECORD_PAYLOAD_PROFILE &&
    (!has(request, "deadline") || isUtc(request.deadline)) &&
    optionalText("nonce") &&
    optionalText("route")
    ? record
    : undefined;
}

/** The reason of `refusal` when it is the responder's conforming answer to the request `digest` names (§6.3). */
async function refusalReason(
  refusal: Fields,
  responder: string,
  digest: string,
): Promise<string | undefined> {
  const reason = get(refusal, "reason");
  if (
    typeof reason !== "string" ||
    !REFUSAL_REASONS.has(reason) ||
    get(refusal, "request_digest") !== digest ||
    get(refusal, "key_id") !== responder ||
    !isUtc(get(refusal, "issued_at")) ||
    (has(refusal, "detail") && typeof refusal.detail !== "string") ||
    (has(refusal, "policy_digest") && !isHex64(refusal.policy_digest))
  )
    return undefined;
  const signed = only(refusal, [
    "issued_at",
    "policy_digest",
    "reason",
    "request_digest",
  ]);
  return (await signedBy(responder, get(refusal, "sig"), signed))
    ? reason
    : undefined;
}

/** An envelope whose signature, digests and answer to the request hold. */
interface Answer {
  readonly artifact: Uint8Array;
  readonly artifactDigest: string;
  readonly freshness: string | number | undefined;
  readonly material: readonly {
    readonly kind: string;
    readonly digest: string;
    readonly octets: Uint8Array;
  }[];
}

/** The verified envelope, or why it is not the responder's answer to the request. */
async function readAnswer(
  fields: Fields,
  binding: "json" | "cbor",
  want: { responder: string; digest: string; record: string; anchor: string },
): Promise<Answer | string> {
  const opaque = (v: Model | undefined): Uint8Array | undefined =>
    binding === "json"
      ? decodeCose(v)
      : v instanceof Uint8Array
        ? v
        : undefined;
  if (get(fields, "profile") !== RECORD_PAYLOAD_PROFILE)
    return "the envelope names another profile";
  if (get(fields, "responder") !== want.responder)
    return "the envelope is not by the responder's key";
  if (get(fields, "request_digest") !== want.digest)
    return "request_digest is not the digest of the request sent";
  if (!isProfileTime(get(fields, "issued_at")))
    return "issued_at is not in the profile's time form";
  const subject = get(fields, "subject");
  if (
    get(fields, "derivation") !== DERIVATION_RECORD_PAYLOAD ||
    !isMap(subject) ||
    Object.keys(subject).length !== 1 ||
    get(subject, "record") !== want.record
  )
    return "the envelope answers another subject or derivation";
  const anchor = get(fields, "anchor");
  if (!isMap(anchor) || get(anchor, "digest") !== want.anchor)
    return "the envelope's anchor is not the checkpoint pinned";
  const freshness = get(anchor, "freshness");
  if (
    Object.keys(anchor).some((m) => m !== "digest" && m !== "freshness") ||
    (has(anchor, "freshness") &&
      typeof freshness !== "string" &&
      !isUint(freshness))
  )
    return "anchor is malformed";
  const entries = has(fields, "verification") ? fields.verification! : [];
  const contents = has(fields, "verification_content")
    ? fields.verification_content!
    : [];
  if (
    !Array.isArray(entries) ||
    !Array.isArray(contents) ||
    (has(fields, "verification") && entries.length === 0) ||
    entries.length !== contents.length
  )
    return "verification and verification_content do not match";
  const material: Answer["material"][number][] = [];
  for (const [i, entry] of entries.entries()) {
    const kind = isMap(entry) ? get(entry, "kind") : undefined;
    const digest = isMap(entry) ? get(entry, "digest") : undefined;
    const octets = opaque(contents[i]);
    if (
      typeof kind !== "string" ||
      typeof digest !== "string" ||
      Object.keys(entry as Fields).length !== 2 ||
      octets === undefined
    )
      return `verification item ${i} is malformed`;
    material.push({ kind, digest, octets });
  }
  const artifact = opaque(get(fields, "artifact"));
  const artifactDigest = get(fields, "artifact_digest");
  if (artifact === undefined || typeof artifactDigest !== "string")
    return "artifact or artifact_digest is malformed";
  const signed = only(fields, [
    "anchor",
    "artifact_digest",
    "derivation",
    "issued_at",
    "profile",
    "request_digest",
    "responder",
    "subject",
    "verification",
  ]);
  if (!(await signedBy(want.responder, get(fields, "sig"), signed)))
    return "the signature does not verify";
  if (toHex(sha256(artifact)) !== artifactDigest)
    return "artifact does not hash to its signed digest";
  const altered = material.findIndex(
    (m) => toHex(sha256(m.octets)) !== m.digest,
  );
  if (altered !== -1)
    return `verification item ${altered} does not hash to its signed digest`;
  return {
    artifact,
    artifactDigest,
    freshness: freshness as string | number | undefined,
    material,
  };
}

// --- the log material (§6.2.1) and the record's header (§6.2.3) ---------------

/** The JCS of a header in the profile's data model, or undefined when `value` is not one. */
function headerBytes(value: unknown): Uint8Array | undefined {
  const within = (v: unknown): boolean => {
    if (v instanceof JsonNumber)
      return /^\d+$/u.test(v.raw) && Number.isSafeInteger(Number(v.raw));
    if (typeof v === "number") return isUint(v);
    if (Array.isArray(v)) return v.every(within);
    return v === null || typeof v !== "object"
      ? true
      : Object.values(v).every(within);
  };
  if (!isMap(value) || (value as unknown) instanceof JsonNumber)
    return undefined;
  try {
    // jcs first: it refuses a value that contains itself.
    const octets = jcs(value);
    return within(value) ? octets : undefined;
  } catch {
    return undefined;
  }
}

function jsonObject(octets: Uint8Array): Record<string, unknown> | undefined {
  try {
    const value = decodeStrictJson(octets);
    return isMap(value) ? value : undefined;
  } catch {
    return undefined;
  }
}

/** Why the record does not commit `artifactDigest` as its one payload (§6.2.3), or undefined when it does. */
function payloadFailure(
  preimage: Uint8Array,
  carried: Uint8Array | undefined,
  artifactDigest: string,
  held: Uint8Array | undefined,
): string | undefined {
  const record = jsonObject(preimage);
  if (record === undefined)
    return "the record-preimage is not one JSON object with no duplicate member";
  let committed: unknown = record;
  for (const part of [
    "model_attestation",
    "compute_attestation",
    "agent_input_digest",
  ])
    committed =
      isMap(committed) && has(committed, part) ? committed[part] : undefined;
  const inline = has(record, RECORD_HEADER_MEMBER);
  if (inline && carried !== undefined)
    return "a record-header is carried beside a record that carries its own header";
  if (!inline && carried === undefined)
    return "the record does not carry its header and the material has no record-header";
  const header = inline ? record[RECORD_HEADER_MEMBER] : jsonObject(carried!);
  const octets = headerBytes(header);
  if (octets === undefined)
    return "the record's header is not one JSON object in the profile's data model";
  const bound = toHex(sha256(octets)) === committed;
  if (inline && bound)
    return "the record binds its header both by commitment and by carrying it";
  if (!inline && !bound)
    return "the record does not commit the carried record-header";
  const members = header as Record<string, unknown>;
  const payloads = has(members, "payload_commitments")
    ? members.payload_commitments
    : undefined;
  if (!Array.isArray(payloads) || payloads.length !== 1)
    return "the record's header does not name exactly one payload commitment";
  if (!isHex64(payloads[0]) || payloads[0] !== artifactDigest)
    return "the artifact is not the payload the record's header commits";
  if (held !== undefined && !equalBytes(held, octets))
    return "the record's header is not the one the requester holds";
  return undefined;
}

/** Steps 8 to 10: the checkpoint's signature under a key the requester accepts. */
async function checkSignature(
  cp: Checkpoint,
  logKeys: readonly RecordPayloadLogKey[],
): Promise<void> {
  const fail = (
    step: string,
    detail: string,
    status: AnchorInclusionStatus = "FAIL",
  ): never => {
    throw new RecordPayloadError(step, detail, status);
  };
  const alg = typeof cp.alg === "bigint" ? Number(cp.alg) : NaN;
  if (cp.crit || !(ALGORITHMS.has(alg) || alg === ALG_ED25519))
    fail(
      "step 8",
      "only the four CLL algorithms with no crit are checked",
      "NOT_CHECKED",
    );
  const kid = cp.kid;
  if (!(kid instanceof Uint8Array) || kid.length !== 32)
    return fail("step 9", "kid is not a 32-octet key identifier");
  const kidHex = toHex(kid);
  const listed = logKeys.find(
    (k) => k.iss === cp.iss && k.sub === cp.sub && k.kid === kidHex,
  );
  if (listed === undefined)
    return fail("step 9", "the checkpoint's key is not accepted for its log");
  const ed25519 = alg === ALG_EDDSA || alg === ALG_ED25519;
  const publicKey = listed.publicKey ?? (ed25519 ? kid : undefined);
  if (publicKey === undefined)
    return fail(
      "step 9",
      "the accepted ML-DSA key gives no public key",
      "INCONCLUSIVE",
    );
  const key = coseKeyFor(publicKey, alg);
  const identifier =
    key === undefined || ed25519
      ? key?.pub
      : await coseKeyThumbprint(key, "SHA-256");
  if (
    key === undefined ||
    identifier === undefined ||
    !equalBytes(identifier, kid)
  )
    return fail("step 10", "kid is not the identifier of the key accepted");
  let valid = false;
  try {
    valid = await verifies(
      key,
      alg,
      sigStructure(cp.protectedHeader, cp.payload),
      cp.signature,
    );
  } catch (error) {
    if (!(error instanceof SignatureNotChecked)) throw error;
    fail("step 10", error.message, "NOT_CHECKED");
  }
  if (!valid) fail("step 10", "the checkpoint's signature does not verify");
}

/** Steps 3 to 14 of §6.2.1 with the readings of §6.2.3. Throws the first that fails. */
async function checkMaterial(
  answer: Answer,
  record: string,
  anchor: string,
  logKeys: readonly RecordPayloadLogKey[],
  held: Uint8Array | undefined,
): Promise<void> {
  const fail = (
    step: string,
    detail: string,
    status: AnchorInclusionStatus = "FAIL",
  ): never => {
    throw new RecordPayloadError(step, detail, status);
  };
  const { material } = answer;
  if (material.length === 0)
    fail("step 2", "no verification material", "NOT_PRESENT");
  const unknown = material.find((m) => !KINDS.includes(m.kind));
  if (unknown !== undefined)
    fail(
      "step 3",
      `kind ${JSON.stringify(unknown.kind)} is not implemented`,
      "NOT_CHECKED",
    );
  const items = new Map(material.map((m) => [m.kind, m]));
  if (items.size !== material.length)
    fail("step 3", "a kind appears more than once");
  const item = (kind: string): Answer["material"][number] =>
    items.get(kind) ?? fail("step 3", `no ${kind} entry`, "NOT_PRESENT");
  const checkpoint = item(CHECKPOINT);
  const inclusion = item(INCLUSION);
  const preimage = item(PREIMAGE);
  if (preimage.digest !== record)
    fail("step 5", "the record-preimage is not the subject record");
  if (checkpoint.digest !== anchor)
    fail("step 6", "the cll-checkpoint entry's digest is not anchor.digest");
  const cp =
    readCheckpoint(checkpoint.octets) ??
    fail("step 7", "the checkpoint is not a CLL -04 checkpoint statement");
  await checkSignature(cp, logKeys);
  if (
    answer.freshness !== undefined &&
    (typeof answer.freshness === "number"
      ? BigInt(answer.freshness) !== cp.logSize
      : answer.freshness !== toProfileTime(cp.issuedAt))
  )
    fail("step 11", "anchor.freshness is not what the checkpoint states");
  const own = ownConsistencyFailure(cp);
  if (own !== undefined) fail("step 12", own);
  const missing = inclusionFailure(
    inclusion.octets,
    lowerHex(record)!,
    cp.commitment,
    cp.logSize,
  );
  if (missing !== undefined) fail("step 13", missing);
  const failure = payloadFailure(
    preimage.octets,
    items.get(HEADER)?.octets,
    answer.artifactDigest,
    held,
  );
  if (failure !== undefined) fail(DERIVATION_RECORD_PAYLOAD, failure);
}

/**
 * Check a whole `record_payload/1` reply as the requester: the envelope under
 * the responder's pinned key first, then the checkpoint, the record's inclusion
 * under it, the record's one header, and the payload that header commits.
 *
 * Resolves to the payload, or to the responder's signed refusal. Rejects with
 * {@link RecordPayloadError} for a request that does not ask this question
 * with that pin and for a reply that fails a check, and with
 * SignatureNotChecked when this runtime cannot check the responder's Ed25519
 * signature. The inputs are copied before the first await.
 */
export async function verifyRecordPayloadReply(
  check: RecordPayloadCheck,
  reply: Uint8Array,
): Promise<RecordPayloadAnswer> {
  const { responder, anchorDigest: anchor, binding = "json" } = check;
  const logKeys = check.logKeys.map(({ publicKey, ...key }) => ({
    ...key,
    ...(publicKey === undefined
      ? {}
      : { publicKey: Uint8Array.from(publicKey) }),
  }));
  const record = askedRecord(check.request, binding, anchor);
  if (record === undefined)
    throw new RecordPayloadError(
      "request",
      `the request does not ask ${DERIVATION_RECORD_PAYLOAD} of a record under ${RECORD_PAYLOAD_PROFILE}, pinning that anchor`,
    );
  const digest = toHex(sha256(check.request));
  let held: Uint8Array | undefined;
  if (check.heldHeader !== undefined) {
    held = headerBytes(check.heldHeader);
    if (held === undefined)
      throw new RecordPayloadError(
        "held header",
        "the held header is not a JSON object in the profile's data model",
      );
  }
  let fields: Fields;
  try {
    fields = readMessage(reply, binding);
  } catch (error) {
    throw new RecordPayloadError(
      "envelope",
      `the reply is unreadable: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
  if (has(fields, "artifact_digest") === has(fields, "reason"))
    throw new RecordPayloadError(
      "envelope",
      "the reply is not exactly one of an envelope and a refusal",
    );
  if (has(fields, "reason")) {
    const reason = await refusalReason(fields, responder, digest);
    if (reason === undefined)
      throw new RecordPayloadError(
        "refusal",
        "the refusal is not the responder's conforming answer to this request",
      );
    return { kind: "refusal", reason };
  }
  const answer = await readAnswer(fields, binding, {
    responder,
    digest,
    record,
    anchor,
  });
  if (typeof answer === "string")
    throw new RecordPayloadError("envelope", answer);
  await checkMaterial(answer, record, anchor, logKeys, held);
  return { kind: "payload", payload: answer.artifact };
}
