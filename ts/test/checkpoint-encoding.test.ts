// The log floor is 0.18.0 because below it one Bundle could get two verdicts by installed version.
// This pins the verdict the floor gives. The Bundle and the two signed
// checkpoints are those of go/bundle/checkpoint_encoding_test.go.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { expect, it } from "vitest";
import { verifyBundle } from "../src/bundle.js";

const fixture = JSON.parse(
  readFileSync(
    resolve(import.meta.dirname, "fixtures-checkpoint-encoding.json"),
    "utf8",
  ),
);

async function checkpointClaim(cose: string) {
  const bundle = {
    ...fixture.bundle,
    checkpoint: { ...fixture.bundle.checkpoint, cose },
  };
  const { strict } = await verifyBundle(bundle, { strict: true });
  return strict.claims.find((x) => x.name === "checkpoint")!;
}

it("passes the first re-signed checkpoint", async () => {
  expect((await checkpointClaim(fixture.first)).status).not.toBe("fail");
});

it("refuses the second", async () => {
  expect(await checkpointClaim(fixture.second)).toMatchObject({
    status: "fail",
    findings: ["checkpoint_signature_malformed"],
  });
});
