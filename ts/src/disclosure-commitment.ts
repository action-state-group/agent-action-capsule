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
