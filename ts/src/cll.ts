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
