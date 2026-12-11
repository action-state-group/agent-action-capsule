// The browser entry bundled as a page bundles it, with and without a `crypto`
// global (no WebCrypto, so no strict result).
import { resolve } from "node:path";
import vm from "node:vm";
import { build } from "esbuild";
import { beforeAll, describe, expect, it } from "vitest";
import {
  brokenCheckpoint,
  emptyHistory,
  signedEmptyHistory,
  unsignedCheckpoint,
  vectorBundle,
  type Obj,
} from "./helpers/verifier-batch.js";

const tsRoot = resolve(import.meta.dirname, "..");
let source: string;

beforeAll(async () => {
  const result = await build({
    entryPoints: [resolve(tsRoot, "src", "browser.ts")],
    bundle: true,
    format: "iife",
    globalName: "Page",
    platform: "browser",
    write: false,
  });
  source = result.outputFiles[0]!.text;
}, 60_000);

interface Read {
  state: string;
  line: string;
  checkpoint: string;
  drawable: boolean;
  verified: boolean;
  strict: boolean;
}

async function read(bundle: Obj, withCrypto: boolean): Promise<Read> {
  const sandbox: Obj = { TextEncoder, TextDecoder, atob, btoa, URL };
  if (withCrypto) sandbox.crypto = globalThis.crypto;
  const context = vm.createContext(sandbox);
  vm.runInContext(source, context);
  sandbox.text = JSON.stringify(bundle);
  const json = await (vm.runInContext(
    `(async () => {
      const context = await Page.buildVerifiedBundleContext(JSON.parse(text));
      const banner = Page.verificationBanner(context, []);
      return JSON.stringify({
        state: banner.state,
        line: banner.line,
        checkpoint: banner.checkpoint,
        drawable: Page.bundleDrawable(context.verification),
        verified: Page.bundleVerified(context.verification),
        strict: context.strict !== undefined,
      });
    })()`,
    context,
  ) as Promise<string>);
  return JSON.parse(json) as Read;
}

describe.each([
  ["with WebCrypto", true],
  ["without a crypto global", false],
])("a page %s", (_label, withCrypto) => {
  const NO_HISTORY = "No history: this log has no records to show";

  it("reads an unsigned empty history as no history (#925)", async () => {
    expect(await read(emptyHistory(), withCrypto)).toEqual({
      state: "incomplete",
      line: NO_HISTORY,
      checkpoint: "absent",
      drawable: true,
      verified: false,
      strict: withCrypto,
    });
  });

  it("reads a validly signed empty history as no history (#925)", async () => {
    expect(await read(signedEmptyHistory(), withCrypto)).toMatchObject({
      line: NO_HISTORY,
      checkpoint: "verified",
      drawable: true,
    });
  });

  it("refuses an empty history with a broken signature (#925)", async () => {
    expect(
      await read(brokenCheckpoint(signedEmptyHistory()), withCrypto),
    ).toMatchObject({
      state: "failed",
      checkpoint: "invalid",
      drawable: false,
    });
  });

  it("reads an unsigned producer selection as not verified (#367)", async () => {
    const result = await read(
      unsignedCheckpoint(
        vectorBundle("strict", "incomplete-producer-selected"),
      ),
      withCrypto,
    );
    // Without a strict result a selection is held back, not failed (#917).
    expect(result).toMatchObject({
      state: "incomplete",
      drawable: withCrypto,
      verified: false,
    });
  });

  it("refuses a selection with a broken proof (#367)", async () => {
    expect(
      await read(
        unsignedCheckpoint(
          vectorBundle("strict", "neg-producer-selected-proof-invalid"),
        ),
        withCrypto,
      ),
    ).toMatchObject({ state: "failed", drawable: false, verified: false });
  });
});
