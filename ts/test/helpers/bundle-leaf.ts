import { createHash } from "node:crypto";
import type { MmrTree } from "@action-state-group/cll";
import { isHex64 } from "../../src/json.js";

/**
 * Appends a Capsule identity with the MMR leaf the Evidence Bundle draft fixes
 * ("The log entry of a record"), SHA-256(0x00 || identity). The leaf is
 * appended finished, so tests do not depend on the one the CLL library writes
 * by default.
 */
export async function appendBundleLeaf(
  tree: MmrTree,
  identity: string,
): Promise<void> {
  if (!isHex64(identity)) throw new TypeError(`not a Capsule ID: ${identity}`);
  const leaf = createHash("sha256")
    .update(Uint8Array.of(0))
    .update(Buffer.from(identity, "hex"))
    .digest();
  await tree.appendLeafValue(Uint8Array.from(leaf));
}
