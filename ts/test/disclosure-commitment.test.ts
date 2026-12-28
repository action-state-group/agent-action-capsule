import { describe, expect, it } from "vitest";

import { jsonDigest } from "../src/json.js";
import { disclosurePayload, resolveDisclosure } from "../src/bundle.js";

const pair = { salt: "000102030405060708090a0b0c0d0e0f", value: "yes" };

async function record(committed: unknown, mark: string) {
  return {
    capsule_id: "a".repeat(64),
    model_attestation: {
      compute_attestation: {
        agent_input_digest: await jsonDigest(committed),
        agent_input_commitment: mark,
      },
    },
  };
}

describe("standalone disclosure resolution follows the commitment mark", () => {
  it.each([
    ["salted-pair/1", pair, "disclosed"],
    ["salted-pair/1", "yes", "disclosure_mismatch"],
    ["salted-pair/2", pair, "disclosure_mismatch"],
  ])("mark %s, supplied %j", async (mark, supplied, state) => {
    const stored = await record(supplied, mark);
    const overlay = { [stored.capsule_id]: { agent_input: supplied } };
    const got = await resolveDisclosure(stored, overlay, "agent_input");
    expect(got.state).toBe(state);
    expect(await disclosurePayload(stored, overlay, "agent_input")).toBe(
      state === "disclosed" ? "yes" : undefined,
    );
  });
});
