// Readers for CLL checkpoints and inclusion proofs shared by the strict
// Bundle checks (bundle.ts) and the parent-log-witness/v1 check
// (parent-witness.ts) and the retained-head check (retained-head.ts). Internal: the package entry points do not re-export it.
import type {
  MmrConsistencyProof,
  MmrInclusionProof,
} from "@action-state-group/cll";
import type { TrustedKey } from "@action-state-group/cll";
import { loadCll, requireCll, requireCllForLeaf } from "./cll.js";
import {
  CborMap,
  CborTag,
  decodeFrameItem,
  HDR_CWT_CLAIMS,
  type CborValue,
} from "./cose-receipt.js";
import {
  isHex64,
  JsonNumber,
  ComputationFailedError,
  errorName,
  rethrowComputationFailure,
} from "./json.js";
import {
  verifyWitnessReceipts,
  type SignedCheckpointFields,
} from "./witness.js";

// A JsonNumber (a decoded number kept with its spelling) is a value, not a
// Bundle object.
export const object = (value: unknown): value is Record<string, unknown> =>
  value !== null &&
  typeof value === "object" &&
  !Array.isArray(value) &&
  !(value instanceof JsonNumber);
export const integer = (value: unknown): value is number =>
  typeof value === "number" && Number.isSafeInteger(value);
export const hex = (value: string): Uint8Array =>
  Uint8Array.from(value.match(/../gu)!, (byte) => Number.parseInt(byte, 16));

export const encodeBase64Url = (bytes: Uint8Array): string =>
  btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(""))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/u, "");
/**
 * Decode unpadded base64url, refusing non-zero trailing bits so each byte
 * string has one spelling, as the Go (strict), Python and Rust decoders do.
 */
export function base64UrlDecode(value: string): Uint8Array {
  const padded = `${value}${"=".repeat((4 - (value.length % 4)) % 4)}`;
  const binary = atob(padded.replaceAll("-", "+").replaceAll("_", "/"));
  const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
  if (encodeBase64Url(bytes) !== value)
    throw new TypeError("non-canonical base64url");
  return bytes;
}
/** A `cose` member's octets, or undefined when it is not unpadded canonical base64url. */
export function decodeCose(encoded: unknown): Uint8Array | undefined {
  if (typeof encoded !== "string" || !/^[A-Za-z0-9_-]*$/u.test(encoded))
    return undefined;
  try {
    return base64UrlDecode(encoded);
  } catch {
    return undefined;
  }
}

// Load cll's COSE checkpoint authenticator through a dynamic import, so that a
// cll without it resolves to undefined instead of failing to load. The pinned
// cll exports it from both its Node and its browser entry.
export type CheckpointMetadata = (
  cose: Uint8Array,
  trustedKeys?: readonly TrustedKey[],
) => Promise<
  | {
      logId: string;
      size: bigint;
      root: string;
      keyId: string;
      timestamp: string;
      previousSize: bigint;
      previousRoot: string;
    }
  | undefined
>;
export async function loadCheckpointMetadata(): Promise<
  CheckpointMetadata | undefined
> {
  try {
    const module = (await loadCll()) as
      | {
          checkpointMetadata?: CheckpointMetadata;
          earlierFormCheckpointMetadata?: CheckpointMetadata;
        }
      | undefined;
    const current = module?.checkpointMetadata;
    if (typeof current !== "function") return undefined;
    const named = module?.earlierFormCheckpointMetadata;
    if (typeof named !== "function") return current;
    // A statement in the draft -01 form is read by cll's named read, so what
    // rests on it keeps its result; the claims carry checkpoint_earlier_form.
    return async (cose, trustedKeys) =>
      (await current(cose, trustedKeys)) ??
      ((await isEarlierForm(cose, trustedKeys))
        ? named(cose, trustedKeys)
        : undefined);
  } catch {
    return undefined;
  }
}

/** The finding a claim resting on a draft -01 checkpoint carries. */
export const EARLIER_FORM_FINDING = "checkpoint_earlier_form";

/**
 * Whether `cose` checks out in the draft -01 form: cll's outcome
 * `earlier-form`, which a cll release without it never gives.
 */
export async function isEarlierForm(
  cose: Uint8Array | undefined,
  trustedKeys?: readonly TrustedKey[],
): Promise<boolean> {
  return (
    cose !== undefined &&
    (await checkpointRefusal(cose, trustedKeys)) === "earlier-form"
  );
}

/**
 * `claim` with the draft -01 label. Its status is unchanged: the signature was
 * verified. A failed claim claims nothing and is left as it is.
 */
export function labelledEarlierForm<
  T extends { readonly status: string; readonly findings: readonly string[] },
>(claim: T): T {
  return claim.status === "fail" ||
    claim.findings.join() === "no_records" ||
    claim.findings.includes(EARLIER_FORM_FINDING)
    ? claim
    : { ...claim, findings: [...claim.findings, EARLIER_FORM_FINDING] };
}

/**
 * The finding for a checkpoint that states a later form's content type under a
 * signature that holds. It was not read, so what rests on it is withheld:
 * never verified, and never failed for its form.
 */
export const LATER_FORM_FINDING = "checkpoint_later_form";

/**
 * Whether `cose` is of a later form: cll's outcome `later-form`. A cll release
 * without it calls the same checkpoint malformed.
 */
export async function isLaterForm(
  cose: Uint8Array | undefined,
  trustedKeys?: readonly TrustedKey[],
): Promise<boolean> {
  return (
    cose !== undefined &&
    (await checkpointRefusal(cose, trustedKeys)) === "later-form"
  );
}

/**
 * The log and key in the protected header of a checkpoint of a later form,
 * which its signature covers; undefined for any other statement. cll has
 * checked that a key given for that log verifies it.
 */
export async function laterFormIdentity(
  cose: Uint8Array | undefined,
  trustedKeys?: readonly TrustedKey[],
): Promise<Pick<SignedCheckpointFields, "log_id" | "key_id"> | undefined> {
  if (cose === undefined || !(await isLaterForm(cose, trustedKeys)))
    return undefined;
  const statement = decodeFrameItem(cose);
  const octets =
    statement instanceof CborTag && Array.isArray(statement.value)
      ? (statement.value as readonly CborValue[])[0]
      : undefined;
  const header =
    octets instanceof Uint8Array ? decodeFrameItem(octets) : undefined;
  if (!(header instanceof CborMap)) return undefined;
  const kid = header.get(4n),
    claims = header.get(HDR_CWT_CLAIMS);
  if (!(kid instanceof Uint8Array) || !(claims instanceof CborMap))
    return undefined;
  const issuer = claims.get(1n),
    subject = claims.get(2n);
  if (typeof issuer !== "string" || typeof subject !== "string")
    return undefined;
  return {
    // cll names another log of the same issuer by both.
    log_id: subject === issuer ? issuer : `${issuer}\u001f${subject}`,
    key_id: Array.from(kid, (byte) => byte.toString(16).padStart(2, "0")).join(
      "",
    ),
  };
}

/**
 * Whether a refusal says nothing about the statement's claims: no key covers
 * it, or this version does not know its form.
 */
export const notRead = (
  refusal: Awaited<ReturnType<CheckpointOutcome>> | undefined,
): refusal is "no-covering-key" | "later-form" =>
  refusal === "no-covering-key" || refusal === "later-form";

type CheckpointOutcome = (
  cose: Uint8Array,
  trustedKeys?: readonly TrustedKey[],
) => Promise<
  | "verified"
  | "no-covering-key"
  | "signature-invalid"
  | "malformed"
  | "claims-not-deterministic"
  | "earlier-form"
  | "later-form"
>;
async function loadCheckpointOutcome(): Promise<CheckpointOutcome | undefined> {
  const module = (await loadCll()) as
    | { checkpointOutcome?: CheckpointOutcome }
    | undefined;
  return typeof module?.checkpointOutcome === "function"
    ? module.checkpointOutcome
    : undefined;
}
/**
 * Why cll did not accept a checkpoint, asked only after it did not, so signed
 * fields never come from anything but the verification that refused it:
 * cll's `checkpointOutcome`, or undefined when the loaded cll has none.
 */
export async function checkpointRefusal(
  cose: Uint8Array,
  trustedKeys?: readonly TrustedKey[],
): Promise<Awaited<ReturnType<CheckpointOutcome>> | undefined> {
  const outcome = await loadCheckpointOutcome();
  try {
    return await peerCall("checkpoint hash", async () =>
      outcome?.(cose, trustedKeys),
    );
  } catch (error) {
    rethrowComputationFailure(error);
    return undefined;
  }
}

/**
 * The caller's checkpoint keys, copied before the first `await` so a later
 * change to the list or its key bytes cannot change what is trusted.
 * `undefined` (not given) stays distinct from `[]` (trust nothing).
 */
export function snapshotCheckpointKeys(
  keys: readonly TrustedKey[] | undefined,
): readonly TrustedKey[] | undefined {
  return keys?.map(({ logId, publicKey }) => ({
    logId,
    publicKey: Uint8Array.from(publicKey),
  }));
}

/**
 * Throws when `keys` is given and the loaded cll cannot verify under it: a
 * browser entry without `checkpointOutcome` takes the COSE octets alone and
 * would ignore the list.
 */
export async function requireCheckpointKeySupport(
  keys: readonly TrustedKey[] | undefined,
): Promise<void> {
  if (keys === undefined) return;
  const verify = await loadCheckpointMetadata();
  if (
    verify === undefined ||
    (verify.length < 2 && (await loadCheckpointOutcome()) === undefined)
  )
    throw new Error(
      "checkpointKeys needs @action-state-group/cll 0.6.0 or later (0.7.0 or later for ML-DSA keys in a browser)",
    );
}

/**
 * The signed fields of a CLL COSE checkpoint that verifies under its own key,
 * or under `trustedKeys` when given, or undefined when it does not verify (or
 * no authenticator is available).
 */
export async function signedCheckpointFields(
  cose: Uint8Array,
  checkpointMetadata?: CheckpointMetadata,
  trustedKeys?: readonly TrustedKey[],
): Promise<SignedCheckpointFields | undefined> {
  const verify = checkpointMetadata ?? (await loadCheckpointMetadata());
  if (verify === undefined) return undefined;
  let metadata: Awaited<ReturnType<CheckpointMetadata>>;
  try {
    metadata = await peerCall("checkpoint hash", () =>
      verify(cose, trustedKeys),
    );
  } catch (error) {
    rethrowComputationFailure(error);
    return undefined;
  }
  return metadata === undefined ? undefined : signedFields(metadata);
}

type SignedMetadata = NonNullable<Awaited<ReturnType<CheckpointMetadata>>>;
const signedFields = (metadata: SignedMetadata): SignedCheckpointFields => ({
  log_id: metadata.logId,
  mmr_size: Number(metadata.size),
  root: metadata.root,
  key_id: metadata.keyId,
  timestamp: metadata.timestamp,
  prev_size: Number(metadata.previousSize),
  prev_root: metadata.previousRoot,
});

type CheckpointOutcomeDetail = (
  cose: Uint8Array,
  trustedKeys?: readonly TrustedKey[],
) => Promise<{ outcome: string; claims?: SignedMetadata }>;

/**
 * The claims cll decoded from a statement it refused only for the order of its
 * claims, or undefined when it returns none. Throws when the loaded cll cannot
 * return them, so an older cll never reports the order for a Bundle whose
 * copies differ.
 */
export async function orderOnlyClaims(
  cose: Uint8Array,
  trustedKeys?: readonly TrustedKey[],
): Promise<SignedCheckpointFields | undefined> {
  const module = (await loadCll()) as
    | { checkpointOutcomeDetail?: CheckpointOutcomeDetail }
    | undefined;
  const detail = module?.checkpointOutcomeDetail;
  if (typeof detail !== "function")
    throw new Error(
      "reading an out-of-order checkpoint needs an @action-state-group/cll that has checkpointOutcomeDetail",
    );
  try {
    const { claims } = await peerCall("checkpoint hash", () =>
      detail(cose, trustedKeys),
    );
    return claims === undefined ? undefined : signedFields(claims);
  } catch (error) {
    rethrowComputationFailure(error);
    return undefined;
  }
}

/**
 * Whether every finding is a record bound to no log position that also has no
 * membership entry: one with an entry, however malformed, claims a position.
 */
export function claimNoPosition(
  bundle: Record<string, unknown>,
  findings: readonly string[],
): boolean {
  const certificate = bundle.completeness_certificate;
  const members = object(certificate) ? certificate.memberships : undefined;
  const unbound = "membership_record_unbound:";
  return (
    findings.length > 0 &&
    findings.every(
      (finding) =>
        finding.startsWith(unbound) &&
        object(members) &&
        !Object.hasOwn(members, finding.slice(unbound.length)),
    )
  );
}

/** A membership's `inclusion_proof`, or undefined when it is malformed. */
export function parseProof(raw: unknown): MmrInclusionProof | undefined {
  if (
    !object(raw) ||
    raw.v !== 1 ||
    raw.kind !== "inclusion" ||
    !integer(raw.size) ||
    !integer(raw.leaf_index) ||
    raw.size < 0 ||
    raw.leaf_index < 0
  )
    return undefined;
  const hashes = (value: unknown): string[] | undefined =>
    Array.isArray(value) && value.every(isHex64) ? value : undefined;
  const witness = hashes(raw.witness),
    left = hashes(raw.peaks_left),
    right = hashes(raw.peaks_right);
  return witness && left && right
    ? {
        v: 1,
        kind: "inclusion",
        size: raw.size,
        leaf_index: raw.leaf_index,
        witness,
        peaks_left: left,
        peaks_right: right,
      }
    : undefined;
}
/**
 * Whether `proof` proves the leaf of `identity` (hex) at `leafIndex` under
 * `root`. Throws CllUnavailableError without cll: callers check first.
 */
/**
 * A call into cll that hashes. cll rejects with a `HashFailureError` when the
 * platform hash fails, and one that lets the platform's own DOMException
 * through means the same: the computation did not run. DataError and
 * NotSupportedError are answers, as in platformCall.
 */
export async function peerCall<T>(
  operation: string,
  run: () => Promise<T>,
): Promise<T> {
  try {
    return await run();
  } catch (error) {
    const name = errorName(error);
    if (
      name === "HashFailureError" ||
      (error instanceof DOMException &&
        name !== "DataError" &&
        name !== "NotSupportedError")
    )
      throw new ComputationFailedError(operation, error);
    throw error;
  }
}

/** The MMR leaf formats `leaf` can name, as checkpointed-local-log names them. */
export type LeafFormat = "mmr-profile-01" | "cll-02";

/**
 * The MMR leaf format `owner` (a certificate, or the `parent` block of
 * `parent-log-witness/v1`) names in `leaf`: the older leaf when the member is
 * absent, `undefined` for any other value, `null` included (Bundle -05 "The
 * leaf of an entry"). A verifier computes this one format and never tries the
 * other.
 */
export function leafFormatOf(
  owner: Record<string, unknown>,
): LeafFormat | undefined {
  if (!Object.hasOwn(owner, "leaf")) return "cll-02";
  const value = owner.leaf;
  return value === "mmr-profile-01" || value === "cll-02" ? value : undefined;
}

export async function verifyProof(
  leafFormat: LeafFormat,
  root: Uint8Array,
  identity: string,
  proof: MmrInclusionProof,
  leafIndex = proof.leaf_index,
): Promise<boolean> {
  const { rootFromPeaks, verifyHexInclusion } = await requireCllForLeaf(
    "verifying an inclusion proof",
    leafFormat,
  );
  const flattened = proof.witness.map(hex);
  return peerCall("inclusion proof hash", async () => {
    if (proof.peaks_right.length)
      flattened.push(await rootFromPeaks(proof.peaks_right.map(hex)));
    flattened.push(...proof.peaks_left.map(hex).toReversed());
    return verifyHexInclusion(
      root,
      BigInt(proof.size),
      BigInt(leafIndex),
      identity,
      flattened,
      leafFormat,
    );
  });
}

export const uint = (value: unknown): value is number =>
  integer(value) && value >= 0;
const hexList = (value: unknown): value is string[] =>
  Array.isArray(value) && value.every(isHex64);

/** A consistency proof (an `earlier.consistency_proof`, or a retained-head proof) as cll's, or undefined when its shape is not the draft's. */
export function consistencyProof(
  raw: unknown,
): MmrConsistencyProof | undefined {
  if (
    !object(raw) ||
    raw.kind !== "consistency" ||
    raw.v !== 1 ||
    !uint(raw.old_size) ||
    !uint(raw.new_size) ||
    !hexList(raw.old_peaks) ||
    !hexList(raw.new_peaks) ||
    !Array.isArray(raw.witness) ||
    !raw.witness.every(hexList)
  )
    return undefined;
  return {
    oldSize: BigInt(raw.old_size),
    newSize: BigInt(raw.new_size),
    oldPeaks: raw.old_peaks.map(hex),
    witness: (raw.witness as string[][]).map((path) => path.map(hex)),
    newPeaks: raw.new_peaks.map(hex),
  };
}

/**
 * The entries of a checkpoint's `witnesses` that are no receipt at all, which
 * needs nothing from the checkpoint. With no directory no receipt is checked
 * against the empty fields given here.
 */
export async function malformedReceipts(
  receipts: unknown,
): Promise<readonly string[]> {
  const nothing: SignedCheckpointFields = {
    log_id: "",
    mmr_size: 0,
    root: "",
    key_id: "",
    timestamp: "",
    prev_size: 0,
    prev_root: "",
  };
  const { findings } = await verifyWitnessReceipts(
    receipts,
    nothing,
    new Uint8Array(),
  );
  return findings.filter((f) => f.startsWith("witness_receipt_malformed:"));
}
