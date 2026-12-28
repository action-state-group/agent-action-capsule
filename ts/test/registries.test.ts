import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, it } from "vitest";
import { registries, sealCapsule, type CapsuleBody } from "../src/index.js";
import { domainValues, provenanceValues } from "../src/registries.js";

const registryMd = readFileSync(
  join(
    dirname(fileURLToPath(import.meta.url)),
    "..",
    "..",
    "spec",
    "REGISTRY.md",
  ),
  "utf8",
);

/**
 * Seeded values of one "## N. `name`" section, read the way the Go and Python
 * references read it: from table rows, ordered-list items, and "Initial
 * contents" lines only, never from prose backticks.
 */
function seededValues(name: string): Set<string> {
  const lines = registryMd.split("\n");
  const start = lines.findIndex((line) =>
    new RegExp(`^## \\d+\\. \`${name.replace(".", "\\.")}\``).test(line),
  );
  if (start < 0) throw new Error(`registry section ${name} not found`);
  const values = new Set<string>();
  for (let i = start + 1; i < lines.length; i++) {
    const line = lines[i]!;
    if (line.startsWith("## ")) break;
    const stripped = line.trim();
    const row = /^\|\s*`([^`]+)`\s*\|/.exec(stripped);
    if (row) values.add(row[1]!);
    const item = /^\d+\.\s+`([^`]+)`\s*$/.exec(stripped);
    if (item) values.add(item[1]!);
    if (stripped.includes("Initial contents")) {
      for (let j = i; j < lines.length && lines[j]!.trim() !== ""; j++) {
        const text =
          j === i
            ? lines[j]!.slice(lines[j]!.indexOf("Initial contents"))
            : lines[j]!;
        for (const match of text.matchAll(/`([^`]+)`/g)) values.add(match[1]!);
      }
    }
  }
  return values;
}

it.each(Object.keys(registries))(
  "registry %s mirrors spec/REGISTRY.md",
  (name) => {
    expect(registries[name as keyof typeof registries]).toEqual(
      seededValues(name),
    );
  },
);

it("the domain and provenance values mirror spec/REGISTRY.md", () => {
  expect(domainValues).toEqual(seededValues("domain"));
  expect(provenanceValues).toEqual(seededValues("provenance"));
});

it("a Capsule that declares a digest_alg is not sealed", async () => {
  const body = {
    spec_version: "draft-mih-scitt-agent-action-capsule-05",
    format_version: "4",
    canonicalization_id: "jcs",
    action_id: "a",
    action_type: "fyi",
    operator: "o",
    developer: "d",
    timestamp: "2026-01-01T00:00:00Z",
    digest_alg: "SHA-384",
  };
  await expect(sealCapsule(body as unknown as CapsuleBody)).rejects.toThrow(
    'unsupported digest_alg "SHA-384"',
  );
});
