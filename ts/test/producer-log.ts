// A record store and a CLL memory log for the Bundle producer tests.
import {
  createCheckpointIdentity,
  MemoryStore,
  MmrTree,
  signCheckpoint,
} from "@action-state-group/cll";
import {
  proofSourceFromCll,
  type ProofSource,
  type RecordStore,
  type StoredRecord,
} from "../src/bundle.js";
import { jcs, jsonDigest } from "../src/json.js";
import {
  createEd25519Identity,
  signCapsuleId,
} from "../src/producer-envelope.js";
import { computeCapsuleId } from "../src/verify.js";
import { appendBundleLeaf } from "./helpers/bundle-leaf.js";

type Obj = Record<string, unknown>;

export const PRODUCER = createEd25519Identity(new Uint8Array(32).fill(0x0b));
export const LOG_KEY = createCheckpointIdentity(new Uint8Array(32).fill(0x2c));
export const LOG_ID = "log:producer-tests";
export const TIMESTAMP = "2026-10-19T00:00:00Z";

export const fromHex = (value: string): Uint8Array =>
  Uint8Array.from(Buffer.from(value, "hex"));

export async function capsule(
  actionId: string,
  options: { parent?: string; cites?: string[]; agentInput?: unknown } = {},
): Promise<Obj> {
  const record: Obj = {
    spec_version: "draft-mih-scitt-agent-action-capsule-04",
    format_version: "4",
    canonicalization_id: "jcs",
    action_id: actionId,
    action_type: "fyi",
    operator: "ACME-CO",
    developer: "agent@v1",
    timestamp: TIMESTAMP,
    assurance: {
      effect_mode: "not_applicable",
      attestation_mode: "self_attested",
      ledger_mode: "standalone",
    },
    disposition: {
      verdict_class: "not_applicable",
      decision: "report",
      approver: "policy",
      human_disposed: false,
    },
  };
  if (options.parent)
    record.chain = { parent_capsule_id: options.parent, relation: "follows" };
  if (options.cites?.length)
    record.references = options.cites.map((digest) => ({
      type: "agent-action-capsule",
      digest_alg: "SHA-256",
      digest,
    }));
  if (options.agentInput !== undefined)
    record.model_attestation = {
      compute_attestation: {
        agent_input_digest: await jsonDigest(options.agentInput),
      },
    };
  record.capsule_id = await computeCapsuleId(record as never);
  return record;
}

export const envelope = (capsuleId: string): Uint8Array =>
  signCapsuleId(capsuleId, PRODUCER);

class NotFound extends Error {
  public readonly code = "not_found";
}

/**
 * A record store in the artifact-store shape: `get` resolves to capsule and
 * envelope bytes, and rejects with an error whose `code` is "not_found".
 */
export class Records implements RecordStore {
  public readonly held = new Map<string, StoredRecord>();
  public put(record: Obj, signed = true): void {
    const id = record.capsule_id as string;
    this.held.set(id, {
      capsule: jcs(record),
      producerEnvelope: signed ? envelope(id) : new Uint8Array(),
    });
  }
  public async get(capsuleId: string): Promise<StoredRecord> {
    const stored = this.held.get(capsuleId);
    if (stored === undefined) throw new NotFound(capsuleId);
    return stored;
  }
}

/**
 * A CLL memory backend holding `leaves` (hex values), checkpointed after the
 * first `checkpointAfter` leaves (all by default).
 */
export async function makeLog(
  leaves: readonly string[],
  records: RecordStore,
  checkpointAfter = leaves.length,
  leafFormat: "mmr-profile-01" | "cll-02" = "cll-02",
): Promise<ProofSource> {
  const backend = new MemoryStore();
  const tree = new MmrTree();
  for (const [index, value] of leaves.entries()) {
    await backend.append({ value: fromHex(value), appendedAt: new Date(0) });
    if (index < checkpointAfter)
      await appendBundleLeaf(tree, value, leafFormat);
  }
  const peaks = tree.peakHashes();
  const signed = await signCheckpoint({
    logId: LOG_ID,
    mmrSize: tree.size,
    peaks,
    previousSize: 0n,
    previousPeaks: [],
    timestamp: TIMESTAMP,
    identity: LOG_KEY,
  });
  await backend.commitCll(0n, undefined, {
    size: tree.size,
    nodes: tree.nodes(),
    indexedSeq: BigInt(checkpointAfter),
    checkpoint: signed.cose,
    checkpointSize: tree.size,
    checkpointIndexedSeq: BigInt(checkpointAfter),
    checkpointPeaks: peaks,
    witnesses: [],
  });
  return proofSourceFromCll(backend, records);
}
