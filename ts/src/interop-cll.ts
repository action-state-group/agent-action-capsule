// The Checkpointed Local Log material of the interop profile
// (spec/interop-profile-v3.md §6.2.1), read by history-card.ts and
// record-payload.ts: the cll-checkpoint statement in the CLL -04 claim form
// and the MMR -01 functions its proofs use. Internal: index.ts does not
// export it.

import {
  CborMap,
  CborTag,
  decodeReceiptItem,
  decodeWellFormedItem,
  type CborValue,
} from "./cose-receipt.js";
import {
  ALG_ED25519,
  ALG_EDDSA,
  ALG_MLDSA65,
  ALG_MLDSA87,
  CRV_ED25519,
  KTY_AKP,
  KTY_OKP,
  type CoseKey,
} from "./cosekey.js";
import { equalBytes } from "./producer-envelope-wire.js";
import { sha256 } from "./sha256.js";

const MAX_SAFE = BigInt(Number.MAX_SAFE_INTEGER);
const MAX_PATH = 64;
const MAX_HEIGHT = 52n;

/** The octets of lowercase hex text, else undefined. */
export function lowerHex(v: unknown): Uint8Array | undefined {
  if (typeof v !== "string" || v.length % 2 !== 0 || !/^[0-9a-f]*$/u.test(v))
    return undefined;
  const out = new Uint8Array(v.length / 2);
  for (let i = 0; i < out.length; i++)
    out[i] = Number.parseInt(v.slice(2 * i, 2 * i + 2), 16);
  return out;
}

export const toHex = (b: Uint8Array): string =>
  Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

// --- MMR -01 ----------------------------------------------------------------

const bitLength = (x: bigint): bigint => BigInt(x.toString(2).length);
const allOnes = (pos: bigint): boolean =>
  pos !== 0n && (pos & (pos + 1n)) === 0n;

function indexHeight(i: bigint): bigint {
  let pos = i + 1n;
  while (!allOnes(pos)) pos = pos - (1n << (bitLength(pos) - 1n)) + 1n;
  return bitLength(pos) - 1n;
}

function hashPosPair(
  pos: bigint,
  left: Uint8Array,
  right: Uint8Array,
): Uint8Array {
  const data = new Uint8Array(8 + left.length + right.length);
  new DataView(data.buffer).setBigUint64(0, pos);
  data.set(left, 8);
  data.set(right, 8 + left.length);
  return sha256(data);
}

/**
 * The leaf at zero-based MMR index `i` for a logged entry, with empty
 * ts-leaf-data (MMR §4.3; CLL §3; profile P-75):
 * SHA-256(0x00 || pos || SHA-256("") || E), pos being i + 1.
 */
function leafValue(i: bigint, entry: Uint8Array): Uint8Array {
  const data = new Uint8Array(41 + entry.length);
  new DataView(data.buffer).setBigUint64(1, i + 1n);
  data.set(sha256(new Uint8Array(0)), 9);
  data.set(entry, 41);
  return sha256(data);
}

function includedRoot(
  i: bigint,
  node: Uint8Array,
  path: readonly Uint8Array[],
): Uint8Array {
  let root = node;
  let g = indexHeight(i);
  for (const sibling of path) {
    if (indexHeight(i + 1n) > g) {
      i += 1n;
      root = hashPosPair(i + 1n, sibling, root);
    } else {
      i += 2n << g;
      root = hashPosPair(i + 1n, root, sibling);
    }
    g += 1n;
  }
  return root;
}

function peakIndices(i: bigint): bigint[] {
  const out: bigint[] = [];
  let peak = 0n;
  let size = i + 1n;
  while (size > 0n) {
    const highest = (1n << (bitLength(size + 1n) - 1n)) - 1n;
    peak += highest;
    out.push(peak - 1n);
    size -= highest;
  }
  return out;
}

/** Whether `size` nodes make a complete MMR; the empty one does. */
const complete = (size: bigint): boolean =>
  size === 0n || indexHeight(size) === 0n;

/** The peaks of a complete MMR of `size` nodes, tallest first. */
const peaksOf = (size: bigint): bigint[] =>
  size === 0n ? [] : peakIndices(size - 1n);

/** The entries a complete MMR of `size` nodes holds: 2^h under a peak of height h. */
const leafCount = (size: bigint): bigint =>
  peaksOf(size).reduce((n, i) => n + (1n << indexHeight(i)), 0n);

const nodeList = (v: CborValue): Uint8Array[] | undefined =>
  Array.isArray(v) &&
  v.length <= MAX_PATH &&
  v.every((x) => x instanceof Uint8Array && x.length === 32)
    ? (v as Uint8Array[])
    : undefined;

/**
 * MMR -01 `consistent_roots` (§8.1.1): the peaks of the MMR of `to` nodes that
 * commit `oldPeaks`, given each old peak's consistency path, or undefined
 * unless the proof has exactly the shape the two sizes imply. An old peak above
 * the split is a peak of the later MMR and has an empty path; every other one
 * reaches the peak at the split height, by a path of that length difference,
 * and all of those reach the same value. Equal sizes are accepted, with every
 * path empty; the caller decides whether a proof between them is allowed.
 */
function consistentRoots(
  from: bigint,
  to: bigint,
  oldPeaks: readonly Uint8Array[],
  paths: readonly Uint8Array[][],
): Uint8Array[] | undefined {
  if (
    from < 1n ||
    from > to ||
    to > MAX_SAFE ||
    !complete(from) ||
    !complete(to)
  )
    return undefined;
  const indices = peaksOf(from);
  if (indices.length !== paths.length || indices.length !== oldPeaks.length)
    return undefined;
  const differing = leafCount(from) ^ leafCount(to);
  const split = differing === 0n ? -1n : bitLength(differing) - 1n;
  const roots: Uint8Array[] = [];
  let merged: Uint8Array | undefined;
  for (let k = 0; k < indices.length; k++) {
    const height = indexHeight(indices[k]!);
    const path = paths[k]!;
    if (BigInt(path.length) !== (height > split ? 0n : split - height))
      return undefined;
    if (height > split) {
      roots.push(oldPeaks[k]!);
      continue;
    }
    const root = includedRoot(indices[k]!, oldPeaks[k]!, path);
    if (merged === undefined) {
      merged = root;
      roots.push(root);
    } else if (!equalBytes(merged, root)) return undefined;
  }
  return roots;
}

/** Whether MMR consistency proof `octets` (§8.1), between tree sizes `from` and `to`, prove `newPeaks` extends `oldPeaks`. */
export function consistencyHolds(
  octets: Uint8Array,
  from: bigint,
  to: bigint,
  oldPeaks: readonly Uint8Array[],
  newPeaks: readonly Uint8Array[],
): boolean {
  let proof: CborValue;
  try {
    proof = decodeReceiptItem(octets, false);
  } catch {
    return false;
  }
  if (!Array.isArray(proof) || proof.length !== 4) return false;
  const [size1, size2, rawPaths, rawRight] = proof as CborValue[];
  const right = nodeList(rawRight!);
  if (
    typeof size1 !== "bigint" ||
    typeof size2 !== "bigint" ||
    size1 !== from ||
    size2 !== to ||
    size1 < 1n ||
    size1 > size2 ||
    !Array.isArray(rawPaths) ||
    rawPaths.length > MAX_PATH ||
    right === undefined
  )
    return false;
  const paths = (rawPaths as CborValue[]).map(nodeList);
  if (paths.some((p) => p === undefined)) return false;
  const roots = consistentRoots(
    size1,
    size2,
    oldPeaks,
    paths as Uint8Array[][],
  );
  if (roots === undefined) return false;
  if (roots.length + right.length !== peakIndices(size2 - 1n).length)
    return false;
  const reached = [...roots, ...right];
  return (
    reached.length === newPeaks.length &&
    reached.every((r, k) => equalBytes(r, newPeaks[k]!))
  );
}

/**
 * Why cll-inclusion-proof `octets` do not prove `entry` a leaf under one of
 * `peaks`, the commitment at `size` nodes (step 13), or undefined when they do.
 */
export function inclusionFailure(
  octets: Uint8Array,
  entry: Uint8Array,
  peaks: readonly Uint8Array[],
  size: bigint,
): string | undefined {
  let proof: CborValue;
  try {
    proof = decodeReceiptItem(octets, false);
  } catch {
    return "the inclusion proof is not deterministic CBOR";
  }
  const items = Array.isArray(proof) ? (proof as CborValue[]) : [];
  const [index, rawPath] = items;
  const path = nodeList(rawPath);
  if (
    items.length !== 2 ||
    typeof index !== "bigint" ||
    index < 0n ||
    index > MAX_SAFE ||
    path === undefined
  )
    return "the inclusion proof is not [index, [32-octet byte strings]]";
  if (indexHeight(index) !== 0n) return "index is not a leaf";
  if (index >= size) return "index is not below log_size";
  if (BigInt(path.length) > MAX_HEIGHT)
    return "the inclusion path is longer than any MMR can have";
  const root = includedRoot(index, leafValue(index, entry), path);
  return peaks.some((peak) => equalBytes(peak, root))
    ? undefined
    : "the inclusion path reaches no peak of commitment";
}

// --- the cll-checkpoint statement ---------------------------------------------

/** A checkpoint whose form is read (step 7); nothing else of it is checked. */
export interface Checkpoint {
  readonly alg: CborValue;
  readonly kid: CborValue;
  readonly crit: boolean;
  readonly iss: string;
  readonly sub: string;
  readonly protectedHeader: Uint8Array;
  readonly payload: Uint8Array;
  readonly signature: Uint8Array;
  readonly issuedAt: string;
  readonly logSize: bigint;
  readonly prevSize: bigint;
  readonly commitment: readonly Uint8Array[];
  readonly prevCommitment: readonly Uint8Array[];
  /** The claim as carried, when `hasConsistencyProof`. */
  readonly consistencyProof: CborValue;
  readonly hasConsistencyProof: boolean;
}

// RFC 3339 date-time, read as the profile's other checkers read issued_at:
// T and Z in either case, a real calendar date, hours below 24 and minutes
// below 60 in the time and in the offset, seconds up to 60 (a leap second), and
// an instant in years 1 to 9999.
const RFC3339 =
  /^(\d{4})-(\d\d)-(\d\d)[Tt](\d\d):(\d\d):(\d\d)(\.\d+)?([Zz]|[+-]\d\d:\d\d)$/u;

/** The instant of an RFC 3339 date-time, its fraction dropped, or undefined. */
export function utcInstant(value: string): Date | undefined {
  const m = RFC3339.exec(value);
  if (m === null) return undefined;
  const [year, month, day, hour, minute, second] = m
    .slice(1, 7)
    .map(Number) as [number, number, number, number, number, number];
  const leap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  if (
    year < 1 ||
    month < 1 ||
    month > 12 ||
    day < 1 ||
    day > days[month - 1]! ||
    hour > 23 ||
    minute > 59 ||
    second > 60
  )
    return undefined;
  const zone = m[8]!;
  const [hours, minutes] = /^[Zz]$/u.test(zone)
    ? [0, 0]
    : [Number(zone.slice(1, 3)), Number(zone.slice(4, 6))];
  if (hours > 23 || minutes > 59) return undefined;
  const offset = (zone[0] === "-" ? -1 : 1) * (60 * hours + minutes);
  const at = new Date(0);
  at.setUTCFullYear(year, month - 1, day);
  at.setUTCHours(hour, minute - offset, second);
  // A leap second or an offset can carry the instant out of years 1 to 9999.
  const reached = at.getUTCFullYear();
  return reached >= 1 && reached <= 9999 ? at : undefined;
}

export const isRfc3339 = (value: string): boolean =>
  utcInstant(value) !== undefined;

/**
 * A commitment at `size` nodes: the 32-octet peaks concatenated tallest
 * first, with no framing (CLL §4.2). The size fixes their number.
 */
function peakList(v: CborValue, size: bigint): Uint8Array[] | undefined {
  if (!(v instanceof Uint8Array) || v.length !== 32 * peaksOf(size).length)
    return undefined;
  return Array.from({ length: v.length / 32 }, (_, i) =>
    v.slice(32 * i, 32 * (i + 1)),
  );
}

function textBytes(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

function bstrHead(length: number): Uint8Array {
  if (length < 24) return Uint8Array.of(0x40 | length);
  if (length < 0x100) return Uint8Array.of(0x58, length);
  if (length < 0x10000) return Uint8Array.of(0x59, length >> 8, length & 0xff);
  return Uint8Array.of(
    0x5a,
    length >>> 24,
    (length >> 16) & 0xff,
    (length >> 8) & 0xff,
    length & 0xff,
  );
}

/** The Signature1 Sig_structure with an empty external AAD (RFC 9052 §4.4). */
export function sigStructure(
  protectedHeader: Uint8Array,
  payload: Uint8Array,
): Uint8Array {
  const parts = [
    Uint8Array.of(0x84, 0x6a),
    textBytes("Signature1"),
    bstrHead(protectedHeader.length),
    protectedHeader,
    Uint8Array.of(0x40),
    bstrHead(payload.length),
    payload,
  ];
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

/** The checkpoint, or undefined when it is not a well-formed cll-checkpoint (§6.2.1 step 7). */
export function readCheckpoint(octets: Uint8Array): Checkpoint | undefined {
  let outer: CborValue;
  try {
    outer = decodeWellFormedItem(octets, true);
  } catch {
    return undefined;
  }
  if (
    !(outer instanceof CborTag) ||
    outer.tag !== 18n ||
    !Array.isArray(outer.value)
  )
    return undefined;
  const body = outer.value as CborValue[];
  if (body.length !== 4) return undefined;
  const [protectedHeader, unprotected, payload, signature] = body;
  if (
    !(protectedHeader instanceof Uint8Array) ||
    !(unprotected instanceof CborMap) ||
    unprotected.entries.length !== 0 ||
    !(payload instanceof Uint8Array) ||
    !(signature instanceof Uint8Array)
  )
    return undefined;
  let header: CborValue, claims: CborValue;
  try {
    header = decodeWellFormedItem(protectedHeader, false);
    claims = decodeWellFormedItem(payload, false);
  } catch {
    return undefined;
  }
  if (!(header instanceof CborMap) || !(claims instanceof CborMap))
    return undefined;
  const cwt = header.get(15n);
  if (!header.has(1n) || !header.has(4n) || !(cwt instanceof CborMap))
    return undefined;
  const iss = cwt.get(1n);
  const sub = cwt.get(2n);
  if (typeof iss !== "string" || typeof sub !== "string") return undefined;
  const logSize = claims.get("log_size");
  const prevSize = claims.get("prev_size");
  const issuedAt = claims.get("issued_at");
  if (
    claims.get("kind") !== "cll-checkpoint" ||
    typeof logSize !== "bigint" ||
    typeof prevSize !== "bigint" ||
    logSize < 0n ||
    prevSize < 0n ||
    prevSize > logSize ||
    logSize > MAX_SAFE ||
    !complete(logSize) ||
    !complete(prevSize) ||
    (claims.has("leaf_count") &&
      claims.get("leaf_count") !== leafCount(logSize)) ||
    typeof issuedAt !== "string" ||
    !isRfc3339(issuedAt)
  )
    return undefined;
  const commitment = peakList(claims.get("commitment"), logSize);
  const prevCommitment = peakList(claims.get("prev_commitment"), prevSize);
  if (commitment === undefined || prevCommitment === undefined)
    return undefined;
  return {
    alg: header.get(1n),
    kid: header.get(4n),
    crit: header.has(2n),
    iss,
    sub,
    protectedHeader,
    payload,
    signature,
    issuedAt,
    logSize,
    prevSize,
    commitment,
    prevCommitment,
    consistencyProof: claims.get("consistency_proof"),
    hasConsistencyProof: claims.has("consistency_proof"),
  };
}

/**
 * Why the checkpoint's own `consistency_proof` breaks CLL §4.4 steps 6 to 8
 * (step 12), or undefined when it does not.
 */
export function ownConsistencyFailure(cp: Checkpoint): string | undefined {
  if (cp.prevSize === 0n || cp.prevSize === cp.logSize) {
    if (cp.hasConsistencyProof)
      return "consistency_proof is present where the log did not grow from an earlier checkpoint";
    return cp.prevSize === cp.logSize &&
      !cp.commitment.every((p, i) => equalBytes(p, cp.prevCommitment[i]!))
      ? "commitment differs from prev_commitment at one size"
      : undefined;
  }
  if (!(cp.consistencyProof instanceof Uint8Array))
    return "consistency_proof is absent or is not a byte string";
  return consistencyHolds(
    cp.consistencyProof,
    cp.prevSize,
    cp.logSize,
    cp.prevCommitment,
    cp.commitment,
  )
    ? undefined
    : "consistency_proof does not prove commitment extends prev_commitment";
}

/** The key as the algorithm `alg` reads it, or undefined when its length does not fit `alg`. */
export function coseKeyFor(
  publicKey: Uint8Array,
  alg: number,
): CoseKey | undefined {
  if (publicKey.length === 32 && (alg === ALG_EDDSA || alg === ALG_ED25519))
    return { kty: KTY_OKP, alg: 0, crv: CRV_ED25519, pub: publicKey };
  if (
    (publicKey.length === 1952 && alg === ALG_MLDSA65) ||
    (publicKey.length === 2592 && alg === ALG_MLDSA87)
  )
    return { kty: KTY_AKP, alg, crv: 0, pub: publicKey };
  return undefined;
}
