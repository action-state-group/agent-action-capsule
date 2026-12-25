import { describe, expect, it } from "vitest";
import { jcs, JcsFloatError, JcsUnsafeIntegerError } from "../src/json.js";

function refusal(value: unknown): unknown {
  try {
    jcs(value);
  } catch (error) {
    return error;
  }
  return undefined;
}

// The same cases as go/canonical and the Rust canonicalizer.
describe("the path of a refused number", () => {
  it.each([
    [{ a: { b: [1, 2.5] } }, "$.a.b[1]"],
    [1.5, "$"],
    [{ "a.b": 1.5 }, '$["a.b"]'],
    [{ "a[0]": 1.5 }, '$["a[0]"]'],
    [{ "": 1.5 }, '$[""]'],
    [{ "a\nb\u001b\u009b": 1.5 }, '$["a\\nb\\u001b\\u009b"]'],
    [{ "a\u2028b\u2029": 1.5 }, '$["a\\u2028b\\u2029"]'],
    [{ 'q"\\': 1.5 }, '$["q\\"\\\\"]'],
  ])("%j is at %s", (value, path) => {
    const error = refusal(value);
    expect(error).toBeInstanceOf(JcsFloatError);
    expect((error as JcsFloatError).path).toBe(path);
  });

  it("names an unsafe integer the same way", () => {
    const error = refusal([{ "n.m": 2 ** 53 }]);
    expect(error).toBeInstanceOf(JcsUnsafeIntegerError);
    expect((error as JcsUnsafeIntegerError).path).toBe('$[0]["n.m"]');
  });
});
