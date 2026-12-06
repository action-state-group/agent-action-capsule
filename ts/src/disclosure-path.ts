import { asJsonObject, type ParsedJson } from "./json.js";

/** Resolve an object-member path from the disclosure eligibility registry. */
export function resolveDisclosurePath(
  root: ParsedJson,
  path: string,
): ParsedJson | undefined {
  let value: ParsedJson | undefined = root;
  for (const member of path.split(".")) {
    if (member === "") return undefined;
    value = asJsonObject(value)?.[member];
    if (value === undefined) return undefined;
  }
  return value;
}

/**
 * Order by code point, as Go, Python and Rust order strings, so the first
 * refusal over several members or recipients is the same in every language
 * (a plain `<` compares UTF-16 code units, which differs above U+FFFF).
 */
export function compareCodePoints(a: string, b: string): number {
  const left = Array.from(a);
  const right = Array.from(b);
  for (let i = 0; i < Math.min(left.length, right.length); i += 1) {
    const x = left[i] as string;
    const y = right[i] as string;
    if (x !== y)
      return (x.codePointAt(0) as number) - (y.codePointAt(0) as number);
  }
  return left.length - right.length;
}
