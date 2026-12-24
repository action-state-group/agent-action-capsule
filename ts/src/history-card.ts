// history_card/2 of draft-mih-agent-evidence-request-03 §8.1.2: the
// positions a card lists, and whether a card in Checkpointed Local Log form
// verifies. Checkpoints are the interop profile's COSE_Sign1 cll-checkpoint
// statements (spec/interop-profile-v3.md §6.2.1 step 7), and the proofs from one
// listed checkpoint to the next are MMR consistency proof octets (MMR -01
// §8.1), both as lowercase hex. Receipts are read in the form
// vectors/evidence-request/history-card-2.json fixes: {checkpoint, witness,
// sig}, Ed25519 by witness over UTF-8 of JCS of {checkpoint, witness}.

import { coseKeyThumbprint, KTY_OKP, verifyWithKeyChecked } from "./cosekey.js";
import { snapshotCheckpointKeys } from "./cll-checkpoint.js";
import type { TrustedKey } from "@action-state-group/cll";
import { verifyEd25519Strict } from "./ed25519-strict.js";
import {
  consistencyHolds,
  coseKeyFor,
  lowerHex,
  ownConsistencyFailure,
  readCheckpoint,
  sigStructure,
  toHex,
  type Checkpoint,
} from "./interop-cll.js";
import { jcs, rethrowComputationFailure } from "./json.js";
import { equalBytes } from "./producer-envelope-wire.js";
import { sha256 } from "./sha256.js";

/** The bounded history card (§8.1.2). */
export const DERIVATION_HISTORY_CARD_2 = "history_card/2";
/** The largest window a card may state (§8.1.2). */
export const MAX_HISTORY_WINDOW = 64;
/** The findings of {@link checkHistoryCard2}, in check order. */
export const HISTORY_CARD_FINDINGS = [
  "card_malformed",
  "window_out_of_range",
  "positions_not_increasing_from_zero",
  "position_missing",
  "position_unexpected",
  "checkpoint_invalid",
  "first_checkpoint_has_predecessor",
  "checkpoint_shrinks",
  "checkpoint_not_successor",
  "proof_invalid",
  "receipt_invalid",
  "anchor_mismatch",
] as const;
export type HistoryCardFinding = (typeof HISTORY_CARD_FINDINGS)[number];

/**
 * P(n, W) (§8.1.2): 0, n - 2^k for every 2^k <= n, and max(0, n - W + 1)
 * through n, ascending, each once. n and W are safe integers.
 */
export function historyPositions(n: number, window: number): number[] {
  if (
    !Number.isSafeInteger(n) ||
    !Number.isSafeInteger(window) ||
    n < 0 ||
    window < 0
  )
    throw new RangeError("n and window are unsigned safe integers");
  const out = new Set<number>([0]);
  for (let step = 1; step <= n; step *= 2) out.add(n - step);
  for (let p = Math.max(0, n - window + 1); p <= n; p++) out.add(p);
  return [...out].sort((a, b) => a - b);
}

const isUint = (v: unknown): v is number =>
  typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
const isMap = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === "object" && !Array.isArray(v);

/**
 * Whether `cur` may be listed after `earlier` (ER -05 §8.1.2 check 4): it is none of
 * those signed checkpoints again (the same protected header and payload
 * octets), and one with the log size of the checkpoint before it names that
 * size and commitment as its predecessor.
 */
function succeeds(earlier: readonly Checkpoint[], cur: Checkpoint): boolean {
  const prev = earlier[earlier.length - 1];
  if (prev === undefined) return true;
  if (
    earlier.some(
      (cp) =>
        equalBytes(cp.protectedHeader, cur.protectedHeader) &&
        equalBytes(cp.payload, cur.payload),
    )
  )
    return false;
  return (
    cur.logSize !== prev.logSize ||
    (cur.prevSize === prev.logSize &&
      cur.prevCommitment.length === prev.commitment.length &&
      cur.prevCommitment.every((p, i) => equalBytes(p, prev.commitment[i]!)))
  );
}

/** Whether `cp` is an EdDSA (-8) checkpoint with no crit whose kid is a 32-octet Ed25519 key that verifies. */
async function ed25519Verified(cp: Checkpoint): Promise<boolean> {
  if (
    cp.alg !== -8n ||
    cp.crit ||
    !(cp.kid instanceof Uint8Array) ||
    cp.kid.length !== 32
  )
    return false;
  try {
    return await verifyEd25519Strict(
      cp.kid,
      cp.signature,
      sigStructure(cp.protectedHeader, cp.payload),
    );
  } catch (error) {
    rethrowComputationFailure(error);
    return false;
  }
}

async function receiptCovers(
  receipt: unknown,
  checkpoint: Uint8Array,
): Promise<boolean> {
  if (!isMap(receipt) || Object.keys(receipt).length !== 3) return false;
  const { checkpoint: covered, witness, sig } = receipt;
  const key = lowerHex(witness);
  const signature = lowerHex(sig);
  if (
    typeof covered !== "string" ||
    covered !== toHex(sha256(checkpoint)) ||
    key === undefined ||
    key.length !== 32 ||
    signature === undefined ||
    signature.length !== 64
  )
    return false;
  try {
    return await verifyEd25519Strict(
      key,
      signature,
      jcs({ checkpoint: covered, witness }),
    );
  } catch (error) {
    rethrowComputationFailure(error);
    return false;
  }
}

interface Entry {
  position: number;
  checkpoint: Uint8Array;
  receipts: unknown[];
  proof: Uint8Array | null;
}

function readCard(
  card: unknown,
): { window: number; entries: Entry[] } | undefined {
  if (!isMap(card) || !isUint(card.window) || !Array.isArray(card.history))
    return undefined;
  const entries: Entry[] = [];
  for (const raw of card.history as unknown[]) {
    if (!isMap(raw)) return undefined;
    if (
      ![
        "position",
        "checkpoint",
        "receipts",
        "consistency_from_previous",
      ].every((m) => m in raw)
    )
      return undefined;
    const checkpoint = lowerHex(raw.checkpoint);
    const proof =
      raw.consistency_from_previous === null
        ? null
        : lowerHex(raw.consistency_from_previous);
    if (
      !isUint(raw.position) ||
      checkpoint === undefined ||
      !Array.isArray(raw.receipts) ||
      proof === undefined
    )
      return undefined;
    entries.push({
      position: raw.position,
      checkpoint,
      receipts: raw.receipts as unknown[],
      proof,
    });
  }
  return { window: card.window, entries };
}

/**
 * Check `card`, the result map of a history_card/2 in Checkpointed Local Log
 * form, against `anchor` (SHA-256 of the octets of the checkpoint the
 * response resolved, lowercase hex) and the log keys the requester accepts
 * for the stream (lowercase hex). Resolves to null when every check of
 * §8.1.2 "Verifying" passes, else the first finding: card_malformed, then
 * checks 1 to 7 in order. Members a profile adds are ignored.
 *
 * A checkpoint verifies here only as EdDSA (-8) under its own kid, a 32-octet
 * Ed25519 key listed in `logKeys`. For Ed25519 (-19), ML-DSA-65 (-49) and
 * ML-DSA-87 (-50) checkpoints use {@link checkHistoryCard2WithKeys}.
 */
export async function checkHistoryCard2(
  card: unknown,
  anchor: string,
  logKeys: readonly string[],
): Promise<HistoryCardFinding | null> {
  return checkCard(
    card,
    anchor,
    async (cp) =>
      (await ed25519Verified(cp)) &&
      logKeys.includes(toHex(cp.kid as Uint8Array)),
  );
}

/**
 * {@link checkHistoryCard2} under checkpoint keys the requester trusts, each
 * for one log: Ed25519 (-8, -19), ML-DSA-65 (-49) or ML-DSA-87 (-50). A
 * checkpoint verifies only under a key whose `logId` is the checkpoint's CWT
 * `iss`, whose identifier under the checkpoint's `alg` is its `kid` (the raw
 * key for Ed25519, the RFC 9679 SHA-256 COSE Key Thumbprint for ML-DSA) and
 * whose signature over the COSE Sig_structure holds. A checkpoint with crit,
 * of any other algorithm, with a non-text iss or sub, or under no such key is
 * `checkpoint_invalid`. Give only the keys accepted for the card's stream
 * (§8.1.2 check 4); no key trusts nothing. The keys are copied before the
 * first await.
 *
 * The checkpoint is in the CLL -04 claim form (interop profile §6.2.1).
 *
 * Rejects with SignatureNotChecked, and never resolves to null, when a
 * checkpoint under a matching ML-DSA key cannot be checked because this
 * runtime has no ML-DSA verifier.
 */
export async function checkHistoryCard2WithKeys(
  card: unknown,
  anchor: string,
  keys: readonly TrustedKey[],
): Promise<HistoryCardFinding | null> {
  const trusted = snapshotCheckpointKeys(keys) ?? [];
  return checkCard(card, anchor, async (cp) => {
    const { iss, kid } = cp;
    if (cp.crit || !(kid instanceof Uint8Array)) return false;
    if (typeof cp.alg !== "bigint" || cp.alg < -1000n || cp.alg > 1000n)
      return false;
    const alg = Number(cp.alg);
    const toBeSigned = sigStructure(cp.protectedHeader, cp.payload);
    for (const key of trusted) {
      if (key.logId !== iss) continue;
      const cose = coseKeyFor(key.publicKey, alg);
      if (cose === undefined) continue;
      const id =
        cose.kty === KTY_OKP
          ? cose.pub
          : await coseKeyThumbprint(cose, "SHA-256");
      if (id === undefined || !equalBytes(id, kid)) continue;
      if (cose.kty === KTY_OKP) {
        let ok = false;
        try {
          ok = await verifyEd25519Strict(cose.pub, cp.signature, toBeSigned);
        } catch (error) {
          rethrowComputationFailure(error);
        }
        if (ok) return true;
      } else if (
        (await verifyWithKeyChecked(cose, alg, toBeSigned, cp.signature)).valid
      )
        return true;
    }
    return false;
  });
}

/**
 * The checks of §8.1.2 "Verifying", with `verified` deciding whether each
 * well-formed checkpoint's signature is accepted.
 */
async function checkCard(
  card: unknown,
  anchor: string,
  verified: (cp: Checkpoint) => Promise<boolean>,
): Promise<HistoryCardFinding | null> {
  const read = readCard(card);
  if (read === undefined) return "card_malformed";
  const { window, entries } = read;
  if (window < 1 || window > MAX_HISTORY_WINDOW) return "window_out_of_range";
  const listed = entries.map((e) => e.position);
  if (
    listed.length === 0 ||
    listed[0] !== 0 ||
    listed.some((p, i) => i > 0 && p <= listed[i - 1]!)
  )
    return "positions_not_increasing_from_zero";
  const expected = historyPositions(listed[listed.length - 1]!, window);
  const have = new Set(listed);
  if (expected.some((p) => !have.has(p))) return "position_missing";
  if (listed.length !== expected.length) return "position_unexpected";

  const checkpoints: Checkpoint[] = [];
  for (const e of entries) {
    const cp = readCheckpoint(e.checkpoint);
    if (
      cp === undefined ||
      !(await verified(cp)) ||
      ownConsistencyFailure(cp) !== undefined
    )
      return "checkpoint_invalid";
    const prev = checkpoints[checkpoints.length - 1];
    if (prev === undefined && cp.prevSize !== 0n)
      return "first_checkpoint_has_predecessor";
    if (prev !== undefined && cp.logSize < prev.logSize)
      return "checkpoint_shrinks";
    if (!succeeds(checkpoints, cp)) return "checkpoint_not_successor";
    checkpoints.push(cp);
  }

  for (let i = 0; i < entries.length; i++) {
    const proof = entries[i]!.proof;
    if (i === 0) {
      if (proof !== null) return "proof_invalid";
      continue;
    }
    const prev = checkpoints[i - 1]!;
    const cur = checkpoints[i]!;
    if (
      proof === null ||
      !consistencyHolds(
        proof,
        prev.logSize,
        cur.logSize,
        prev.commitment,
        cur.commitment,
      )
    )
      return "proof_invalid";
  }

  for (const e of entries)
    for (const r of e.receipts)
      if (!(await receiptCovers(r, e.checkpoint))) return "receipt_invalid";

  if (toHex(sha256(entries[entries.length - 1]!.checkpoint)) !== anchor)
    return "anchor_mismatch";
  return null;
}
