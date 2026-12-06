import { buildDisclosureEnvelope } from "./disclosure-envelope.js";
import { asJsonObject, decodeStrictJson, type ParsedJson } from "./json.js";
import { disclosureEligibleFields } from "./registries.js";

/**
 * Build a Disclosure Envelope from a plain disclosure policy file.
 *
 * The policy file is non-normative tooling: it adds no member or vocabulary to
 * the Disclosure Envelope profile and only chooses among its
 * disclosure-eligible members. A recipient id is a label the producer chooses,
 * not an identity; the file binds no id to a key or an organization.
 */
export const POLICY_FORMAT_VERSION = "1";

export const POLICY_MALFORMED = "policy_malformed";
export const POLICY_RECIPIENT_REQUIRED = "policy_recipient_required";
export const POLICY_UNKNOWN_RECIPIENT = "policy_unknown_recipient";
export const POLICY_MEMBER_NOT_IN_RECORD = "policy_member_not_in_record";

const INELIGIBLE = "disclosure_ineligible_field";

const malformed = (detail: string): Error =>
  new Error(`${POLICY_MALFORMED}: ${detail}`);

/**
 * Validate a policy file's text and return each recipient's member list. The
 * text is one string. A byte order mark, a lone surrogate, a repeated object
 * name, over-deep nesting, an unknown key, an unsupported `format_version`, and
 * a repeated or non-eligible member name all refuse the whole policy.
 */
export function parseDisclosurePolicy(
  policyText: string,
): Map<string, string[]> {
  if (typeof policyText !== "string") throw malformed("the policy is not text");
  let value: ParsedJson;
  try {
    value = decodeStrictJson(policyText);
  } catch (error) {
    // A repeated object name (a recipient named twice is ambiguous) is refused
    // here with the other syntax errors.
    throw malformed(error instanceof Error ? error.message : String(error));
  }
  const top = asJsonObject(value);
  if (
    top === undefined ||
    Object.keys(top).length !== 2 ||
    !Object.hasOwn(top, "format_version") ||
    !Object.hasOwn(top, "recipients")
  )
    throw malformed(
      "the policy must be an object with exactly format_version and recipients",
    );
  if (top.format_version !== POLICY_FORMAT_VERSION)
    throw malformed("unsupported format_version");
  const recipients = asJsonObject(top.recipients);
  if (recipients === undefined || Object.keys(recipients).length === 0)
    throw malformed("recipients must be a non-empty object");
  const result = new Map<string, string[]>();
  // Sorted by code point, as the other languages sort, so the first refusal is
  // the same in every language.
  const byCodePoint = (a: string, b: string): number => {
    const left = Array.from(a);
    const right = Array.from(b);
    for (let i = 0; i < Math.min(left.length, right.length); i += 1) {
      const x = left[i] as string;
      const y = right[i] as string;
      if (x !== y)
        return (x.codePointAt(0) as number) - (y.codePointAt(0) as number);
    }
    return left.length - right.length;
  };
  for (const recipient of Object.keys(recipients).sort(byCodePoint)) {
    const raw = recipients[recipient] as ParsedJson;
    if (recipient === "") throw malformed("a recipient id must not be empty");
    const entry = asJsonObject(raw);
    if (
      entry === undefined ||
      Object.keys(entry).length !== 1 ||
      !Object.hasOwn(entry, "disclose")
    )
      throw malformed(
        `recipient ${JSON.stringify(recipient)} must be an object with exactly disclose`,
      );
    const list = entry.disclose;
    if (!Array.isArray(list) || !list.every((m) => typeof m === "string"))
      throw malformed(
        `disclose for ${JSON.stringify(recipient)} must be a list of member names`,
      );
    const members = list as string[];
    if (new Set(members).size !== members.length)
      throw malformed(
        `disclose for ${JSON.stringify(recipient)} repeats a member`,
      );
    for (const member of members) {
      if (!Object.hasOwn(disclosureEligibleFields, member))
        throw new Error(`${INELIGIBLE}: ${member}`);
    }
    result.set(recipient, [...members]);
  }
  return result;
}

/**
 * Build the one Disclosure Envelope the policy allows `recipient`. `record`
 * maps a member name to the preimage the producer holds; only the members the
 * policy lists for `recipient` are copied from it (default deny). The call
 * throws, producing no envelope, when the policy is malformed or ambiguous,
 * the recipient is empty or not named exactly, or a listed member is missing
 * from `record`. DE-1 through DE-3 still run on the selected members.
 */
export async function buildDisclosureEnvelopeFromPolicy(
  capsule: Record<string, ParsedJson>,
  record: Record<string, ParsedJson>,
  policyText: string,
  recipient: string,
): Promise<{
  capsule: Record<string, ParsedJson>;
  disclosures: Record<string, ParsedJson>;
}> {
  const policy = parseDisclosurePolicy(policyText);
  if (typeof recipient !== "string" || recipient === "")
    throw new Error(`${POLICY_RECIPIENT_REQUIRED}: name one recipient`);
  const listed = policy.get(recipient);
  if (listed === undefined)
    throw new Error(`${POLICY_UNKNOWN_RECIPIENT}: ${recipient}`);
  // Sorted by code unit (member names are ASCII), so the first refusal is the
  // same everywhere.
  const members = [...listed].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const selected: Record<string, ParsedJson> = {};
  for (const member of members) {
    if (!Object.hasOwn(record, member))
      throw new Error(`${POLICY_MEMBER_NOT_IN_RECORD}: ${member}`);
    selected[member] = record[member] as ParsedJson;
  }
  for (const member of members) {
    await buildDisclosureEnvelope(capsule, {
      [member]: selected[member] as ParsedJson,
    });
  }
  return buildDisclosureEnvelope(capsule, selected);
}
