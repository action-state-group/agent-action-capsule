import {
  asJsonObject,
  Computations,
  isHex64,
  jsonDigest,
  JsonNumber,
  rethrowComputationFailure,
  setMember,
  type ParsedJson,
} from "./json.js";
import { commitmentMark, isSaltedPair } from "./disclosure-commitment.js";
import { compareCodePoints, resolveDisclosurePath } from "./disclosure-path.js";
import { disclosureEligibleFields } from "./registries.js";
import { MAX_NESTING_DEPTH } from "./nesting.js";
import { verifyClass1Outcome, type VerificationResult } from "./verify.js";

export const DISCLOSURE_MATCH = "disclosure_match";
export const DISCLOSURE_MISMATCH = "disclosure_mismatch";
/** A member under a commitment mark this reader does not know: not compared. */
export const DISCLOSURE_UNCHECKED = "disclosure_unchecked";
/** The mark of a digest taken over a `{salt, value}` pair (registry section 10). */
export const COMMITMENT_SALTED_PAIR = "salted-pair/1";
export const DISCLOSURE_INELIGIBLE_FIELD = "disclosure_ineligible_field";
export const DISCLOSURE_NO_COMMITTED_DIGEST = "disclosure_no_committed_digest";

export interface DisclosureFinding {
  readonly member: string;
  readonly code: string;
}

/**
 * Whether `value` nests more than {@link MAX_NESTING_DEPTH} levels or holds
 * anything but what the strict decoder produces: null, booleans, strings,
 * numbers, {@link JsonNumber}, plain arrays (no holes, no accessors) and plain
 * objects (own data properties only). A class instance, a function, a getter
 * or a `toJSON` method is refused because `JSON.stringify` would run it, and
 * the walk reads data descriptors only, so it never runs one itself. One
 * depth-first walk that stops at the first problem, so a value that contains
 * itself or shares a subtree is refused before anything expands it.
 */
function unsafeNesting(value: unknown): boolean {
  const stack: [unknown, number][] = [[value, 0]];
  while (stack.length !== 0) {
    const [node, depth] = stack.pop()!;
    if (
      node === null ||
      typeof node === "boolean" ||
      typeof node === "string" ||
      typeof node === "number" ||
      node instanceof JsonNumber
    )
      continue;
    if (typeof node !== "object") return true;
    const prototype: unknown = Object.getPrototypeOf(node);
    const isArray = Array.isArray(node);
    if (
      isArray
        ? prototype !== Array.prototype
        : prototype !== Object.prototype && prototype !== null
    )
      return true;
    if (depth >= MAX_NESTING_DEPTH) return true;
    const descriptors = Object.getOwnPropertyDescriptors(node);
    let keys: readonly (string | symbol)[] = Reflect.ownKeys(descriptors);
    if (isArray) {
      // An array's own properties are exactly `length` and the indices below
      // it. Counting alone would let an extra property stand in for a hole.
      const length = (node as unknown[]).length;
      if (keys.length !== length + 1) return true;
      keys = Array.from({ length }, (_, i) => String(i));
    }
    for (const key of keys) {
      const descriptor = descriptors[key as string] as
        | PropertyDescriptor
        | undefined;
      if (descriptor === undefined || !("value" in descriptor)) return true;
      stack.push([descriptor.value, depth + 1]);
    }
  }
  return false;
}

/**
 * A deep copy of a value {@link unsafeNesting} accepts, read through data
 * descriptors only, so no getter or `toJSON` runs. As the digest reads them:
 * every index of an array, enumerable or not, and an object's own enumerable
 * string members.
 */
function copyJson(value: unknown): ParsedJson {
  if (value instanceof JsonNumber)
    return new JsonNumber(
      Object.getOwnPropertyDescriptor(value, "raw")?.value as string,
    );
  if (value === null || typeof value !== "object") return value as ParsedJson;
  if (Array.isArray(value))
    return Array.from({ length: value.length }, (_, i) =>
      copyJson(Object.getOwnPropertyDescriptor(value, i)?.value),
    );
  const out: Record<string, ParsedJson> = {};
  for (const [key, descriptor] of Object.entries(
    Object.getOwnPropertyDescriptors(value),
  ))
    if (descriptor.enumerable) setMember(out, key, copyJson(descriptor.value));
  return out;
}

/** The data member at `path`, or undefined; an accessor is never run. */
function dataMember(root: unknown, path: string): unknown {
  let value = root;
  for (const member of path.split(".")) {
    if (value === null || typeof value !== "object") return undefined;
    value = Object.getOwnPropertyDescriptor(value, member)?.value;
  }
  return value;
}

/**
 * Build a Disclosure Envelope after enforcing DE-1 through DE-3, for the first
 * failing member in sorted order. The envelope's own JSON text nests at most
 * 128 levels (capsule draft, Conventions) and the envelope adds two levels
 * around a preimage and one around the Capsule, so a preimage nested more
 * than 126 levels, or a Capsule more than 127, is refused as
 * `disclosure_mismatch` (for the Capsule with the detail `capsule`): no
 * envelope is built that a strict reader of its text would refuse. The
 * returned Capsule and preimages are copies, taken before any digest is
 * computed; changing the arguments afterwards does not change them.
 */
export async function buildDisclosureEnvelope(
  capsule: Record<string, ParsedJson>,
  disclosures: Record<string, ParsedJson>,
): Promise<{
  capsule: Record<string, ParsedJson>;
  disclosures: Record<string, ParsedJson>;
}> {
  // Deep copies of both, taken before the first await and read through data
  // descriptors only: what is checked below is what is returned, whatever the
  // caller does meanwhile, and no code of the caller's runs. A value that
  // cannot be copied is left undefined and refused in its turn.
  const copies = new Map<string, ParsedJson | undefined>();
  for (const [member, descriptor] of Object.entries(
    Object.getOwnPropertyDescriptors(disclosures),
  )) {
    if (!descriptor.enumerable) continue;
    const safe =
      "value" in descriptor &&
      !unsafeNesting({ disclosures: { [member]: descriptor.value } });
    copies.set(member, safe ? copyJson(descriptor.value) : undefined);
  }
  const sealed = unsafeNesting({ capsule }) ? undefined : copyJson(capsule);
  const commitments = new Map<string, unknown>();
  for (const [member, path] of Object.entries(disclosureEligibleFields))
    commitments.set(member, dataMember(sealed ?? capsule, path));

  for (const member of [...copies.keys()].sort(compareCodePoints)) {
    if (!Object.hasOwn(disclosureEligibleFields, member)) {
      throw new Error(`${DISCLOSURE_INELIGIBLE_FIELD}: ${member}`);
    }
    const committed = commitments.get(member);
    if (!isHex64(committed)) {
      throw new Error(`${DISCLOSURE_NO_COMMITTED_DIGEST}: ${member}`);
    }
    const value = copies.get(member);
    const mark = commitmentMark(sealed ?? capsule, member);
    if (mark !== undefined && mark !== COMMITMENT_SALTED_PAIR) {
      throw new Error(`${DISCLOSURE_UNCHECKED}: ${member}`);
    }
    if (mark !== undefined && !isSaltedPair(value)) {
      throw new Error(`${DISCLOSURE_MISMATCH}: ${member}`);
    }
    let computed: string | undefined;
    try {
      if (value !== undefined) computed = await jsonDigest(value);
    } catch (error) {
      rethrowComputationFailure(error);
      computed = undefined;
    }
    if (computed !== committed) {
      throw new Error(`${DISCLOSURE_MISMATCH}: ${member}`);
    }
  }
  if (sealed === undefined) {
    throw new Error(`${DISCLOSURE_MISMATCH}: capsule`);
  }
  const checked: Record<string, ParsedJson> = {};
  for (const [member, value] of copies)
    setMember(checked, member, value as ParsedJson);
  return {
    capsule: sealed as Record<string, ParsedJson>,
    disclosures: checked,
  };
}

export interface DisclosureEnvelopeResult {
  readonly ok: boolean;
  readonly capsuleResult: VerificationResult;
  readonly disclosuresChecked: number;
  readonly disclosuresMatched: number;
  readonly disclosureFindings: readonly DisclosureFinding[];
}

/** Verify an AAC Disclosure Envelope through DE-3 without conflating Class 1. */
export async function verifyDisclosureEnvelope(
  envelope: ParsedJson,
): Promise<DisclosureEnvelopeResult> {
  const wrapper = asJsonObject(envelope);
  // As in Go and Python, a missing `capsule` member is verified as null and
  // fails; an envelope object is never read as its own Capsule.
  const capsule = wrapper === undefined ? envelope : (wrapper.capsule ?? null);
  const computations = new Computations();
  const { result: capsuleResult, failure } = await verifyClass1Outcome(capsule);
  computations.record(failure);
  const disclosures = asJsonObject(wrapper?.disclosures);
  const findings: DisclosureFinding[] = [];
  const capsuleObject = asJsonObject(capsule);

  if (disclosures !== undefined) {
    for (const [member, value] of Object.entries(disclosures).sort(
      ([left], [right]) => (left < right ? -1 : left > right ? 1 : 0),
    )) {
      const path = Object.hasOwn(disclosureEligibleFields, member)
        ? disclosureEligibleFields[
            member as keyof typeof disclosureEligibleFields
          ]
        : undefined;
      if (path === undefined) {
        findings.push({ member, code: DISCLOSURE_INELIGIBLE_FIELD });
        continue;
      }
      const committed =
        capsuleObject === undefined
          ? undefined
          : resolveDisclosurePath(capsuleObject, path);
      if (typeof committed !== "string" || !/^[0-9a-f]{64}$/u.test(committed)) {
        findings.push({ member, code: DISCLOSURE_NO_COMMITTED_DIGEST });
        continue;
      }
      const mark = commitmentMark(capsuleObject, member);
      if (mark !== undefined && mark !== COMMITMENT_SALTED_PAIR) {
        findings.push({ member, code: DISCLOSURE_UNCHECKED });
        continue;
      }
      if (mark !== undefined && !isSaltedPair(value)) {
        findings.push({ member, code: DISCLOSURE_MISMATCH });
        continue;
      }
      let matches: boolean | undefined = false;
      try {
        matches = await computations.attempt(
          async () => (await jsonDigest(value)) === committed,
        );
      } catch {
        matches = false;
      }
      // A member whose digest failed was not compared: it gets no finding.
      if (matches === undefined) continue;
      findings.push({
        member,
        code: matches ? DISCLOSURE_MATCH : DISCLOSURE_MISMATCH,
      });
    }
  }

  computations.rejectUnless(
    capsuleResult.findings.some((finding) => finding.severity === "error") ||
      findings.some((finding) => finding.code !== DISCLOSURE_MATCH),
  );

  const matched = findings.filter(
    (finding) => finding.code === DISCLOSURE_MATCH,
  ).length;
  return {
    ok:
      computations.failure === undefined &&
      capsuleResult.ok &&
      findings.every((finding) => finding.code === DISCLOSURE_MATCH),
    capsuleResult,
    disclosuresChecked: findings.length,
    disclosuresMatched: matched,
    disclosureFindings: findings,
  };
}
