import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const temporary = mkdtempSync(join(tmpdir(), "aac-package-"));
const run = (command, args, cwd = temporary) =>
  execFileSync(command, args, {
    cwd,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });

try {
  const [packed] = JSON.parse(
    run(
      "npm",
      ["pack", "--ignore-scripts", "--json", "--pack-destination", temporary],
      root,
    ),
  );
  assert(packed.files.some(({ path }) => path === "LICENSE"));
  writeFileSync(
    join(temporary, "package.json"),
    JSON.stringify({ private: true, type: "module" }),
  );
  run("npm", [
    "install",
    "--ignore-scripts",
    "--no-audit",
    "--no-fund",
    join(temporary, packed.filename),
  ]);
  const drivers = ["better-sqlite3", "fs-ext", "mysql2", "pg"];
  const notInstalled = (names, by) => {
    for (const name of names)
      assert(
        !existsSync(join(temporary, "node_modules", name)),
        `${name} was installed by ${by}`,
      );
  };
  notInstalled(["@action-state-group/cll", ...drivers], "the core package");

  writeFileSync(
    join(temporary, "core.mjs"),
    `
    import assert from "node:assert/strict";
    import * as core from "@action-state-group/agent-action-capsule/core";
    const capsule = await core.sealCapsule({
      spec_version: "draft-mih-scitt-agent-action-capsule-05",
      format_version: "4", canonicalization_id: "jcs",
      action_id: "package-check", action_type: "fyi",
      operator: "operator", developer: "developer",
      timestamp: "2026-10-05T00:00:00Z", references: [],
    });
    assert((await core.verifyClass1(capsule)).ok);
    assert.equal(typeof core.jsonDigest, "function");
    // The ML-DSA fallback is a dependency, so the install carries it and the
    // verify-only function the verifier loads.
    const noble = await import("@noble/post-quantum/ml-dsa.js");
    assert.equal(typeof noble.ml_dsa65.verify, "function");
    assert.equal(typeof noble.ml_dsa87.verify, "function");
    assert.equal(typeof core.verifyProducerEnvelope, "function");
    assert.equal("verifyBundle" in core, false);
    assert.equal("createEd25519Identity" in core, !process.execArgv.includes("--conditions=browser"));
    const settlement = await import("@action-state-group/agent-action-capsule/settlement");
    assert.equal((await settlement.verifySettlements([null])).conforming, false);
    const witness = await import("@action-state-group/agent-action-capsule/witness");
    assert.equal((await witness.verifyCoseReceipt(new Uint8Array(), new Uint8Array(), new Uint8Array())).ok, false);
    for (const name of ["verifyReceipt", "verifyRekorReceipt", "verifyScrapiReceipt", "witnessRowFor", "witnessRowKeys"])
      assert.equal(typeof witness[name], "function");
  `,
  );
  run(process.execPath, [join(temporary, "core.mjs")]);
  run(process.execPath, ["--conditions=browser", join(temporary, "core.mjs")]);
  console.log(
    "Packed core, settlement and witness: Node/browser imports, async verification and installation without CLL/storage PASS",
  );

  // The README's example, as written: it type-checks and it runs.
  const example = readFileSync(join(root, "README.md"), "utf8").match(
    /^```ts\n([\s\S]*?)^```$/m,
  );
  assert(example, "ts/README.md has no ts example");
  writeFileSync(join(temporary, "readme.mts"), example[1]);
  run(process.execPath, [
    join(root, "node_modules/typescript/bin/tsc"),
    ...["--noEmit", "--strict", "--target", "es2022", "--module", "nodenext"],
    ...["--types", "node", "--typeRoots", join(root, "node_modules/@types")],
    "readme.mts",
  ]);
  writeFileSync(join(temporary, "readme.mjs"), example[1]);
  assert.equal(
    run(process.execPath, [join(temporary, "readme.mjs")]),
    "true\n",
  );
  console.log("README example against the packed package PASS");

  // The optional peer is absent: the root (Node and browser conditions) and
  // /bundle load, a Bundle with no checkpoint verifies, and a certificate that
  // needs the MMR proofs fails closed naming no accusation against the producer.
  writeFileSync(
    join(temporary, "no-cll.mjs"),
    `
    import assert from "node:assert/strict";
    import { readFileSync } from "node:fs";
    import * as rootEntry from "@action-state-group/agent-action-capsule";
    import { verifyBundle } from "@action-state-group/agent-action-capsule/bundle";
    assert.equal(rootEntry.verifyBundle, verifyBundle);
    const fixture = JSON.parse(readFileSync(${JSON.stringify(join(root, "..", "vectors", "bundle", "report-single-record.json"))}, "utf8"));
    const bundle = fixture.cases[0].bundle;
    const certified = JSON.stringify(await verifyBundle(bundle));
    assert(certified.includes("completeness_verifier_unavailable"), certified);
    assert(!certified.includes("completeness_certificate_invalid"), certified);
    const plain = { ...bundle };
    delete plain.checkpoint;
    delete plain.completeness_certificate;
    const bare = JSON.stringify(await verifyBundle(plain));
    assert(bare.includes("completeness_evidence_absent"), bare);
    assert(!bare.includes("verifier_unavailable"), bare);
  `,
  );
  run(process.execPath, [join(temporary, "no-cll.mjs")]);
  run(process.execPath, [
    "--conditions=browser",
    join(temporary, "no-cll.mjs"),
  ]);
  console.log(
    "Packed root and /bundle without CLL (Node and browser conditions): import, checkpoint-free Bundle verifies, certificate fails closed PASS",
  );

  // CLL_PACKAGE is a tarball of a checkpointed-local-log source snapshot
  // (scripts/cll_source.py), whose version need not match the peer pin.
  // Without it, as when publishing, the registry release the packed manifest
  // declares as its peer.
  const snapshot = process.env.CLL_PACKAGE;
  const peer = JSON.parse(
    readFileSync(
      join(
        temporary,
        "node_modules/@action-state-group/agent-action-capsule/package.json",
      ),
      "utf8",
    ),
  ).peerDependencies["@action-state-group/cll"];
  run("npm", [
    "install",
    "--no-audit",
    "--no-fund",
    ...(snapshot
      ? ["--legacy-peer-deps", snapshot]
      : [`@action-state-group/cll@${peer}`]),
  ]);
  // CLL's storage drivers are optional peers: a reader installs none. A
  // snapshot is installed with --legacy-peer-deps, which installs no peer at
  // all, so what CLL declares is read too.
  notInstalled(drivers, "@action-state-group/cll");
  const cll = JSON.parse(
    readFileSync(
      join(temporary, "node_modules/@action-state-group/cll/package.json"),
      "utf8",
    ),
  );
  for (const name of drivers)
    assert(
      cll.peerDependenciesMeta?.[name]?.optional === true &&
        cll.dependencies?.[name] === undefined,
      `@action-state-group/cll does not declare ${name} an optional peer`,
    );
  if (snapshot)
    assert.equal(
      readFileSync(
        join(temporary, "node_modules/@action-state-group/cll/dist/index.js"),
        "utf8",
      ),
      run("tar", ["-xOzf", resolve(snapshot), "package/dist/index.js"]),
      "the loaded @action-state-group/cll is not CLL_PACKAGE",
    );
  writeFileSync(
    join(temporary, "bundle.mjs"),
    `
    import assert from "node:assert/strict";
    import { readFileSync } from "node:fs";
    import { bundleDigest, verifyBundle } from "@action-state-group/agent-action-capsule/bundle";
    import * as legacy from "@action-state-group/agent-action-capsule";
    const fixture = JSON.parse(readFileSync(${JSON.stringify(join(root, "..", "vectors", "bundle", "report-single-record.json"))}, "utf8"));
    for (const testCase of fixture.cases) {
      const result = await verifyBundle(testCase.bundle);
      assert.equal(result.graphClosure.status, testCase.expected.graph_closure);
      assert.equal(result.intervalCoverage.status, testCase.expected.interval_coverage);
      assert.equal(result.perRecordMembership.status, testCase.expected.per_record_membership);
      assert.equal(result.bundleDigest, await bundleDigest(testCase.bundle));
    }
    assert.equal(legacy.verifyBundle, verifyBundle);
    for (const name of ["caseRecord", "conversationDate", "buildDating", "hostCaseDay",
      "buildDisclosureEnvelopeFromPolicy"])
      assert.equal(typeof legacy[name], "function", name);
    const strictVectors = JSON.parse(readFileSync(${JSON.stringify(join(root, "..", "vectors", "bundle", "strict", "vectors.json"))}, "utf8"));
    for (const testCase of strictVectors.cases.slice(0, 3)) {
      const result = await verifyBundle(testCase.bundle, { strict: true });
      assert.equal(result.strict.verdict, testCase.expect.verdict);
    }
    // A checkpoint no key covers is unverified, and alg -19 needs no key list:
    // both need a CLL that says why a checkpoint did not verify.
    const outcomes = strictVectors.checkpoint_outcomes;
    for (const id of ["ml-dsa-no-key-list", "ed25519-19-no-key-list"]) {
      const testCase = outcomes.cases.find((c) => c.id === id);
      assert(testCase, "missing case " + id);
      const result = await verifyBundle(testCase.bundle, { strict: true });
      assert.equal(result.strict.verdict, testCase.expect.verdict, id);
    }
  `,
  );
  run(process.execPath, [join(temporary, "bundle.mjs")]);
  // The root's browser entry (dist/browser.js), which browser bundles of a
  // consumer such as the viewer resolve, exports the same reference API.
  writeFileSync(
    join(temporary, "root-browser.mjs"),
    `
    import assert from "node:assert/strict";
    import * as root from "@action-state-group/agent-action-capsule";
    for (const name of ["caseRecord", "conversationDate", "buildDating", "hostCaseDay",
      "buildDisclosureEnvelopeFromPolicy"])
      assert.equal(typeof root[name], "function", name);
  `,
  );
  run(process.execPath, [
    "--conditions=browser",
    join(temporary, "root-browser.mjs"),
  ]);
  console.log(
    "Packed Bundle (plain and strict) and existing root with explicitly installed CLL, and the root's browser entry, PASS",
  );
} finally {
  rmSync(temporary, { recursive: true, force: true });
}
