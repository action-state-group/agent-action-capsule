import { describe, expect, it } from "vitest";

import { jsonDigest } from "../src/json.js";
import { disclosurePayload, resolveDisclosure } from "../src/bundle.js";
import {
  notCheckedText,
  shownMark,
  withheldUnknownText,
} from "../src/disclosure-commitment.js";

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
    ["salted-pair/2", pair, "disclosure_unchecked"],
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

describe("the words for a mark this reader does not know", () => {
  it.each([
    ["<img src=x onerror=alert(1)>`", "imgsrcxonerroralert1"],
    [`salted-pair/${"9".repeat(500)}`, `salted-pair/${"9".repeat(52)}`],
    [{ toString: (): string => "no" }, ""],
  ])("shows %j as a bounded string", (mark, shown) => {
    expect(shownMark(mark)).toBe(shown);
    expect(notCheckedText(mark)).toContain(`(\`${shown}\`)`);
    expect(withheldUnknownText(mark)).toContain(`(\`${shown}\`)`);
  });

  it("never shows the value, and says it was not checked", async () => {
    const stored = await record(pair, "other/1");
    const given = await resolveDisclosure(
      stored,
      { [stored.capsule_id]: { agent_input: pair } },
      "agent_input",
    );
    expect(given).toEqual({
      state: "disclosure_unchecked",
      note: notCheckedText("other/1"),
    });
    expect(await resolveDisclosure(stored, {}, "agent_input")).toEqual({
      state: "withheld",
      note: withheldUnknownText("other/1"),
    });
  });
});
