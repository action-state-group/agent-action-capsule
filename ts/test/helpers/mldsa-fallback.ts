// A switch over the pure-JavaScript ML-DSA fallback for tests. A test file
// installs it with
//   vi.mock("@noble/post-quantum/ml-dsa.js", async () =>
//     (await import("./helpers/mldsa-fallback.js")).mockNoble());
// and then sets `fallback.mode`: "real" runs the library, "unloadable" makes
// loading it fail, "throws" makes its verify throw.
export const fallback: { mode: "real" | "unloadable" | "throws" } = {
  mode: "real",
};

interface Dsa {
  verify: (sig: Uint8Array, msg: Uint8Array, pub: Uint8Array) => boolean;
}

export async function mockNoble(): Promise<Record<string, unknown>> {
  const real = await import("../../node_modules/@noble/post-quantum/ml-dsa.js");
  const wrap = (dsa: Dsa): Dsa => ({
    verify: (sig, msg, pub) => {
      if (fallback.mode === "throws") throw new Error("injected failure");
      return dsa.verify(sig, msg, pub);
    },
  });
  const guard = (dsa: Dsa): Dsa => {
    if (fallback.mode === "unloadable") throw new Error("cannot load");
    return wrap(dsa);
  };
  return {
    get ml_dsa65() {
      return guard(real.ml_dsa65 as unknown as Dsa);
    },
    get ml_dsa87() {
      return guard(real.ml_dsa87 as unknown as Dsa);
    },
  };
}
