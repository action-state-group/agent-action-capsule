import { createHash } from "node:crypto";
import type { MmrTree } from "@action-state-group/cll";
import { isHex64 } from "../../src/json.js";

/** `pos`, one more than the leaf's MMR node index, and SHA-256(""). */
function position(nodeIndex: bigint): Uint8Array {
  const pos = Buffer.alloc(8);
  pos.writeBigUInt64BE(nodeIndex + 1n);
  return Buffer.concat([pos, createHash("sha256").digest()]);
}

/**
 * Appends a Capsule identity with the MMR leaf the Evidence Bundle draft fixes
 * ("The log entry of a record"), SHA-256(0x00 || identity). The leaf is
 * appended finished, so tests do not depend on the one the CLL library writes
 * by default. With "mmr-profile-01" it is SHA-256(0x00 || pos || SHA-256("")
 * || identity).
 */
export async function appendBundleLeaf(
  tree: MmrTree,
  identity: string,
  leafFormat: "mmr-profile-01" | "cll-02" = "cll-02",
): Promise<void> {
  if (!isHex64(identity)) throw new TypeError(`not a Capsule ID: ${identity}`);
  const leaf = createHash("sha256")
    .update(Uint8Array.of(0))
    .update(leafFormat === "cll-02" ? new Uint8Array() : position(tree.size))
    .update(Buffer.from(identity, "hex"))
    .digest();
  await tree.appendLeafValue(Uint8Array.from(leaf));
}
