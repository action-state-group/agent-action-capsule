// The one place that loads the optional peer `@action-state-group/cll`.
//
// cll is an optional peer dependency, so no module of this package may import
// it statically: the package root must load without it. Every cll-backed
// function loads it here, on first use, and says which peer is missing when it
// is not installed. The literal specifier stays in plain sight so a bundler
// resolves cll's browser entry for the page build.
import type * as CllModule from "@action-state-group/cll";

export type Cll = typeof CllModule;

export const CLL_PEER = "@action-state-group/cll";

/** Thrown by a cll-backed function when the optional peer is not installed. */
export class CllUnavailableError extends Error {
  constructor(what: string) {
    super(`${what} needs ${CLL_PEER}: install ${CLL_PEER}`);
    this.name = "CllUnavailableError";
  }
}

/**
 * Thrown when the installed cll cannot compute the leaf format a proof names.
 * cll before 0.12.0 ignores the format argument and would check the proof by
 * the `cll-02` rule, so no such proof is handed to it.
 */
export class CllLeafFormatError extends CllUnavailableError {
  constructor(what: string, leafFormat: string) {
    super(what);
    this.message = `${what} under the ${leafFormat} leaf needs ${CLL_PEER} 0.12.0 or later; the installed one does not compute that leaf`;
    this.name = "CllLeafFormatError";
  }
}

let loaded: Cll | undefined;

/** cll, or undefined when the optional peer is not installed. */
export async function loadCll(): Promise<Cll | undefined> {
  if (loaded !== undefined) return loaded;
  try {
    loaded = await import("@action-state-group/cll");
  } catch {
    return undefined;
  }
  return loaded;
}

/** cll; throws {@link CllUnavailableError} naming `what` when it is not installed. */
export async function requireCll(what: string): Promise<Cll> {
  const cll = await loadCll();
  if (cll === undefined) throw new CllUnavailableError(what);
  return cll;
}

/**
 * cll for a proof under `leafFormat`; throws {@link CllLeafFormatError} when it
 * cannot compute that leaf. Every cll has `cll-02`, its only rule before 0.12.0.
 */
export async function requireCllForLeaf(
  what: string,
  leafFormat: "mmr-profile-01" | "cll-02",
): Promise<Cll> {
  const cll = await requireCll(what);
  if (leafFormat !== "cll-02" && !("requireLeafFormat" in cll))
    throw new CllLeafFormatError(what, leafFormat);
  return cll;
}
