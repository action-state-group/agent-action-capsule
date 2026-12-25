// The record-keys/v1 extension of the Evidence Bundle (-05): the ML-DSA public
// keys a Bundle's record signatures name. The twin of go/bundle/record_keys.go.

import { asJsonObject, type ParsedJson } from "./json.js";
import { equalBytes } from "./producer-envelope-wire.js";
import { envelopeHeader } from "./producer-envelope-verification.js";
import {
  ALG_EDDSA,
  coseKeyThumbprint,
  KTY_AKP,
  parseCoseKey,
  selectKey,
  type CoseKey,
} from "./cosekey.js";
import { sha256 } from "./sha256.js";

export const RECORD_KEYS_V1 = "record-keys/v1";

const MAX_RECORD_KEYS = 16;
// The longest hex an ML-DSA-87 COSE_Key and a Producer Envelope (8192 octets)
// can be: nothing longer is decoded here.
const MAX_KEY_HEX = 2 * (2592 + 16);
const MAX_ENVELOPE_HEX = 2 * 8192;

export interface IgnoredRecordKey {
  /** The entry's index in `cose_keys`. */
  readonly index: number;
  readonly reason: "malformed" | "duplicate" | "unnamed";
}

/**
 * What a record-keys/v1 block held that was not used. The block never fails a
 * record or the Bundle.
 */
export interface RecordKeysReport {
  /** Not an object with a `cose_keys` array of one to 16 entries. */
  readonly malformedBlock: boolean;
  readonly ignored: readonly IgnoredRecordKey[];
}

/** Where the ML-DSA key of a verified record signature came from. */
export type RecordKeySource = "caller" | "bundle";

const HEX = /^(?:[0-9a-f]{2})+$/;

const object = (value: unknown): Record<string, unknown> | undefined =>
  asJsonObject(value as ParsedJson | undefined);

function unhex(value: unknown, limit: number): Uint8Array | undefined {
  if (typeof value !== "string" || value.length > limit || !HEX.test(value))
    return undefined;
  return Uint8Array.from(value.match(/../g)!, (pair) => parseInt(pair, 16));
}

/** The protected alg and kid of a record's envelope, verifying nothing. */
function headerOf(
  record: unknown,
): { alg: number; kid: Uint8Array } | undefined {
  const given = object(record);
  // Its own member, as the verifier reads it.
  const signature =
    given && Object.hasOwn(given, "signature") ? given.signature : undefined;
  if (typeof signature !== "string" || signature.length > MAX_ENVELOPE_HEX)
    return undefined;
  // A record's signature may be in either case of hex.
  const data = unhex(signature.toLowerCase(), MAX_ENVELOPE_HEX);
  return data && envelopeHeader(data);
}

/**
 * An entry that is the lowercase hex of an ML-DSA-65 or ML-DSA-87 public
 * COSE_Key holding exactly kty, alg and pub, deterministically encoded.
 */
async function carriedKey(
  entry: unknown,
): Promise<{ key: CoseKey; text: string } | undefined> {
  const data = unhex(entry, MAX_KEY_HEX);
  if (!data) return undefined;
  let key: CoseKey;
  try {
    key = parseCoseKey(data);
  } catch {
    return undefined;
  }
  if (key.kty !== KTY_AKP) return undefined;
  // The thumbprint is over the deterministic kty, alg, pub encoding, so an
  // entry holding anything else does not hash to it.
  const print = await coseKeyThumbprint(key, "SHA-256");
  if (!print || !equalBytes(print, sha256(data))) return undefined;
  return { key, text: entry as string };
}

/** Whether the envelope of `record` names `key`. */
async function selects(key: CoseKey, record: unknown): Promise<boolean> {
  const header = headerOf(record);
  if (!header || header.alg !== key.alg) return false;
  return (await selectKey(header.kid, [key])).found;
}

/**
 * The keys of `bundle`'s record-keys/v1 block that a record signature names,
 * and what was ignored. No report when the Bundle carries no such block.
 */
export async function readRecordKeys(
  bundle: unknown,
): Promise<{ keys: CoseKey[]; report?: RecordKeysReport }> {
  const value = object(bundle);
  const extensions = object(value?.extensions);
  if (!extensions || !Object.hasOwn(extensions, RECORD_KEYS_V1))
    return { keys: [] };
  const entries = object(extensions[RECORD_KEYS_V1])?.cose_keys;
  if (
    !Array.isArray(entries) ||
    entries.length === 0 ||
    entries.length > MAX_RECORD_KEYS
  )
    return { keys: [], report: { malformedBlock: true, ignored: [] } };
  const records = Array.isArray(value?.records) ? value.records : [];
  const keys: CoseKey[] = [];
  const ignored: IgnoredRecordKey[] = [];
  const seen = new Set<string>();
  for (const [index, entry] of entries.entries()) {
    const carried = await carriedKey(entry);
    if (!carried) {
      ignored.push({ index, reason: "malformed" });
      continue;
    }
    if (seen.has(carried.text)) {
      ignored.push({ index, reason: "duplicate" });
      continue;
    }
    seen.add(carried.text);
    let named = false;
    for (const record of records)
      if (await selects(carried.key, record)) {
        named = true;
        break;
      }
    if (named) keys.push(carried.key);
    else ignored.push({ index, reason: "unnamed" });
  }
  return { keys, report: { malformedBlock: false, ignored } };
}

/**
 * The keys to grade `record` under: the caller's, with a carried key added
 * only when the caller has none for the envelope's kid. `source` is where the
 * ML-DSA key would come from, undefined for an envelope that names none.
 */
export async function recordKeysFor(
  record: unknown,
  caller: readonly CoseKey[],
  carried: readonly CoseKey[],
): Promise<{ keys: readonly CoseKey[]; source?: RecordKeySource }> {
  const header = headerOf(record);
  // Only an ML-DSA kid is a thumbprint a key has to be matched to.
  if (!header || header.alg === ALG_EDDSA || header.kid.length === 0)
    return { keys: caller };
  if ((await selectKey(header.kid, caller)).found)
    return { keys: caller, source: "caller" };
  for (const key of carried)
    if (await selects(key, record))
      return { keys: [...caller, key], source: "bundle" };
  return { keys: caller };
}

/**
 * The deterministically encoded COSE_Key of an ML-DSA public key, holding
 * exactly kty, alg and pub: the octets its thumbprint is computed over.
 */
function akpKey({ alg, pub }: CoseKey): Uint8Array {
  // {1: 7, 3: alg, -1: pub}; alg is -49 or -50, pub over 255 octets.
  const out = new Uint8Array(10 + pub.length);
  out.set([
    0xa3,
    0x01,
    KTY_AKP,
    0x03,
    0x38,
    -1 - alg,
    0x20,
    0x59,
    pub.length >> 8,
    pub.length & 0xff,
  ]);
  out.set(pub, 10);
  return out;
}

const hex = (data: Uint8Array): string =>
  Array.from(data, (byte) => byte.toString(16).padStart(2, "0")).join("");

/**
 * The bundle with record-keys/v1 added: each of the caller's ML-DSA keys that
 * a carried record's signature names, once, in the order the records first
 * name them. No block when none is named. Past 16 keys the rest are left out
 * and their kids returned: a reader treats their records as with no block.
 */
export async function addRecordKeys<T extends Record<string, unknown>>(
  bundle: T,
  candidates: readonly CoseKey[],
): Promise<{ bundle: T; leftOut: string[] }> {
  const records = Array.isArray(bundle.records) ? bundle.records : [];
  const entries: string[] = [];
  const leftOut: string[] = [];
  const seen = new Set<string>();
  for (const record of records) {
    const header = headerOf(record);
    if (!header || header.alg === ALG_EDDSA) continue;
    const selected = await selectKey(header.kid, candidates);
    if (
      !selected.found ||
      selected.key.kty !== KTY_AKP ||
      selected.key.alg !== header.alg
    )
      continue;
    const text = hex(akpKey(selected.key));
    if (seen.has(text)) continue;
    seen.add(text);
    if (entries.length < MAX_RECORD_KEYS) entries.push(text);
    else leftOut.push(hex(header.kid));
  }
  // The producer owns the block: one a caller slipped in is dropped.
  const out: Record<string, unknown> = { ...bundle };
  const extensions = {
    ...(Object.hasOwn(out, "extensions") ? object(out.extensions) : undefined),
  };
  delete extensions[RECORD_KEYS_V1];
  if (entries.length) extensions[RECORD_KEYS_V1] = { cose_keys: entries };
  if (Object.keys(extensions).length) out.extensions = extensions;
  else delete out.extensions;
  return { bundle: out as T, leftOut };
}
