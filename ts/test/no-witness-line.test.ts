import { describe, expect, it } from "vitest";
import { buildVerifiedBundleContext } from "../src/bundle.js";
import { verificationBanner } from "../src/verification-page.js";
import { sealEvidenceBundle, TEST_KEYS } from "./helpers/sealed-bundle.js";

// The line says "This file carries no witness receipt", so it may stand only
// where that is true.
const LINE =
  "Not checked here: an outside witness. This file carries no witness receipt.";

type Obj = Record<string, unknown>;

async function banner(signCheckpoint: boolean, more: Obj = {}) {
  const { bundle } = await sealEvidenceBundle(
    { root: "act", records: [{ capsule_id: "act", key_id: TEST_KEYS.a }] },
    { signCheckpoint },
  );
  return verificationBanner(
    await buildVerifiedBundleContext({ ...bundle, ...more }),
    [],
  );
}

describe("the banner line of a file without a witness receipt", () => {
  it("is said when every check passed and no receipt is carried", async () => {
    const b = await banner(true);
    expect(b).toMatchObject({
      state: "incomplete",
      verdict: "valid",
      line: LINE,
    });
    // The detail is a field of its own, with the sentence a viewer matches.
    expect(b.detail).toBe(
      "No witness receipt covers this log's checkpoint, so only its producer vouches for it.",
    );
  });

  it("is not said when a receipt is carried that this page cannot check", async () => {
    const b = await banner(true, {
      receipts: [{ witness: "w", time: "t", grade: "mmr-verified" }],
    });
    expect(b).toMatchObject({ state: "incomplete", verdict: "valid" });
    expect(b.line).not.toBe(LINE);
  });

  it("is not said when the bundle's own checks are incomplete", async () => {
    const b = await banner(false);
    expect(b).toMatchObject({ state: "incomplete", verdict: "incomplete" });
    expect(b.line).not.toBe(LINE);
  });
});
