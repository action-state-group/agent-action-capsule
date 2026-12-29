// The commitment mark of a disclosable member, read before any digest.

function own(value: unknown, key: string): unknown {
  return value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    Object.hasOwn(value, key)
    ? (value as Record<string, unknown>)[key]
    : undefined;
}

/** The mark beside the member's digest, or undefined when there is none. */
export function commitmentMark(capsule: unknown, member: string): unknown {
  return own(
    own(own(capsule, "model_attestation"), "compute_attestation"),
    `${member}_commitment`,
  );
}

/** True for exactly `{salt, value}` with at least 16 bytes of lower-case hex. */
export function isSaltedPair(value: unknown): boolean {
  const salt = own(value, "salt");
  return (
    typeof salt === "string" &&
    /^(?:[0-9a-f]{2}){16,}$/u.test(salt) &&
    Object.keys(value as object).length === 2 &&
    Object.hasOwn(value as object, "value")
  );
}

/**
 * What a reader reads from a value whose digest has matched: the value inside
 * the pair on a marked member. `ok` is false under an unknown mark, and for a
 * marked member supplied as anything but a pair.
 */
export function readDisclosed(
  mark: unknown,
  supplied: unknown,
): { ok: true; value: unknown } | { ok: false } {
  if (mark === undefined) return { ok: true, value: supplied };
  if (mark !== "salted-pair/1" || !isSaltedPair(supplied)) return { ok: false };
  return { ok: true, value: (supplied as Record<string, unknown>)["value"] };
}

/** True for a mark this reader does not know. */
export function unknownMark(mark: unknown): boolean {
  return mark !== undefined && mark !== "salted-pair/1";
}

const MARK_CHARACTERS = /[^a-z0-9._/-]/gu;
const MARK_LENGTH = 64;

/**
 * A mark as a person may be shown it: a bounded string of the registry's
 * characters. Nothing else is taken from the record's value.
 */
export function shownMark(mark: unknown): string {
  return typeof mark === "string"
    ? mark.slice(0, MARK_LENGTH).replace(MARK_CHARACTERS, "")
    : "";
}

/** For a value that was given under a mark this reader does not know. */
export function notCheckedText(mark: unknown): string {
  return `Not checked. This record seals the field in a form this reader does not know (\`${shownMark(mark)}\`). The value that came with it was not compared with the record and is not shown.`;
}

/** For a field with such a mark and no value. */
export function withheldUnknownText(mark: unknown): string {
  return `Withheld. The field is sealed in a form this reader does not know (\`${shownMark(mark)}\`).`;
}
