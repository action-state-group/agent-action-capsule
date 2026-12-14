// The p256 key type of Controller Binding v0 (CB §3.3, §4.1): the ECDSA
// check on a known answer where x(R) >= n, the key decoding, and the pair API
// on the p256 vectors' own two keys (CB §6.2).
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  bindingAppliesTo,
  bindingBindsPair,
  parseProfileTime,
  verifyBinding,
  type Instant,
} from "../src/controller-binding.js";
import { onP256, verifyP256 } from "../src/p256.js";

const hexBytes = (text: string): Uint8Array =>
  Uint8Array.from(text.match(/../gu) ?? [], (b) => parseInt(b, 16));
const encoder = new TextEncoder();

// x(R) >= n: the key is solved from the signature, Q = u2^-1 (R - u1 G) with
// R the point of least x >= n, so nobody holds its private key. The same
// triple is in the Go, Python and Rust p256 tests, and the Python test
// confirms it with an independent ECDSA implementation.
const KEY =
  "023779ece93630d3ecb41ca8f3f81dafb23ceb56e8e48fe1b28f013da5184eb640";
const MESSAGE = "controller-binding-v0: x(R) >= n known-answer test";
const SIG = "00".repeat(31) + "03" + "00".repeat(31) + "01";

describe("p256", () => {
  it("compares x(R) mod n with r", () => {
    expect(
      verifyP256(hexBytes(KEY), encoder.encode(MESSAGE), hexBytes(SIG)),
    ).toBe(true);
    expect(
      verifyP256(hexBytes(KEY), encoder.encode(MESSAGE + "."), hexBytes(SIG)),
    ).toBe(false);
  });

  it("refuses what is not a compressed point", () => {
    const message = encoder.encode(MESSAGE);
    const key = hexBytes(KEY);
    expect(onP256(key)).toBe(true);
    expect(
      verifyP256(Uint8Array.of(4, ...key.subarray(1)), message, hexBytes(SIG)),
    ).toBe(false);
    expect(verifyP256(key.subarray(0, 32), message, hexBytes(SIG))).toBe(false);
    // x = p + 5 is not below p: it is refused, never reduced (x = 5 is on
    // the curve, so a verifier that reduced it would decode a point).
    const tooLarge = hexBytes(
      "02ffffffff00000001000000000000000000000001000000000000000000000004",
    );
    expect(onP256(tooLarge)).toBe(false);
    expect(verifyP256(tooLarge, message, hexBytes(SIG))).toBe(false);
  });
});

interface Case {
  id: string;
  inputs: {
    halves: { octets_text: string }[];
    binding: { octets_text: string };
    revocations?: { octets_text: string }[];
  };
}
const cases = (
  JSON.parse(
    readFileSync(
      resolve(
        process.cwd(),
        "..",
        "vectors",
        "controller-binding-v0",
        "vectors.json",
      ),
      "utf8",
    ),
  ) as { cases: Case[] }
).cases;

async function run(id: string) {
  const c = cases.find((x) => x.id === id)!;
  const times: Instant[] = c.inputs.halves.map(
    (h) =>
      parseProfileTime(
        (JSON.parse(h.octets_text) as { issued_at: string }).issued_at,
      )!,
  );
  const report = await verifyBinding(c.inputs.binding.octets_text, times, {
    revocations: (c.inputs.revocations ?? []).map((r) => r.octets_text),
  });
  const keys = (JSON.parse(c.inputs.binding.octets_text) as { keys: string[] })
    .keys;
  return { report, a: keys[0]!, b: keys[1]! };
}

// valid-p256-key binds a half's Ed25519 key to the p256 key: for those two
// keys it applies, a revocation by the p256 key stops it, and the same
// revocation with a high-S signature does not.
describe("p256 bindings through the pair API", () => {
  it("applies to its own two keys, until the p256 key revokes it", async () => {
    const valid = await run("valid-p256-key");
    expect(bindingBindsPair(valid.report, valid.a, valid.b)).toBe(true);
    expect(bindingAppliesTo(valid.report, valid.b, valid.a)).toBe(true);
    const revoked = await run("p256-revoked");
    expect(revoked.a).toBe(valid.a);
    expect(bindingAppliesTo(revoked.report, valid.a, valid.b)).toBe(false);
    const highS = await run("p256-revoked-high-s");
    expect(bindingAppliesTo(highS.report, valid.a, valid.b)).toBe(true);
  });
});
