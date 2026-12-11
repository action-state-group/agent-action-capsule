// The Result-root gate: which verified member of a bundle's root carries the
// Result v0 the bundle is rooted on. One decision, shared with the Go gate
// (go/evidenceresult/root.go: CarriesResult, RootOf); both run
// vectors/result-root/. Internal: the package entry points do not re-export
// this module, so its names are not public API. `buildResultRoot` and
// `carriesResultDocument` in result-root.ts are its public faces.
import { verifiedPayload, type VerifiedBundleContext } from "./bundle.js";
import {
  EvidenceGraphError,
  isObject,
  type DisclosureField,
  type RecordWithId,
} from "./evidence-graph.js";

/** The document's `result_version` (result-root.ts RESULT_VERSION). */
export const GATE_RESULT_VERSION = "evidence-result-v0";
/** The book header's `record_type` (result-root.ts RESULT_RECORD_TYPE). */
export const GATE_RESULT_RECORD_TYPE = "evidence_result";
/**
 * One implementation's member, not an AAC member: the top-level capsule
 * member through which the evidencebook library carries the record header of
 * a record its caller sealed. Such a record discloses its own `agent_input`,
 * never a header, so only the payload form applies to it.
 */
export const RECORD_HEADER_MEMBER = "evidence_record_header";

export type GateForm = "payload" | "book";

export interface GateCarrier {
  readonly capsuleId: string;
  readonly member: DisclosureField;
  readonly form: GateForm;
  /** As carried: the member in payload form, the header's `statement` in book form (possibly absent or not an object). */
  readonly document: unknown;
}

export type RootGateKind =
  | "bundle_malformed"
  | "root_not_supplied"
  | "root_failed_verification"
  | "not_result"
  | "both_members"
  | "second_carrier"
  | "statement_missing";

export type NotResultReason =
  | "nothing_disclosed"
  | "other_record_type"
  | "other_document"
  | "no_carrier";

export interface NotResult {
  readonly reason: NotResultReason;
  readonly headerMember?: string;
  readonly recordType?: string;
  readonly member?: string;
  readonly specVersion?: string;
}

/** A refusal of the gate, with the Go RootError's kind and data. */
export class RootGateError extends EvidenceGraphError {
  constructor(
    message: string,
    readonly kind: RootGateKind,
    readonly capsuleId: string | undefined,
    readonly notResult?: NotResult,
    readonly carriers?: readonly GateCarrier[],
  ) {
    super(message);
  }
}

export interface GateRoot {
  readonly record: RecordWithId;
  readonly member: DisclosureField;
  readonly form: GateForm;
  readonly document: Record<string, unknown>;
}

/** Every verified member of `record` that carries a Result v0, `agent_output` first. */
export function gateCarriers(
  context: VerifiedBundleContext,
  record: RecordWithId,
): GateCarrier[] {
  const inline = Object.hasOwn(record, RECORD_HEADER_MEMBER);
  const carriers: GateCarrier[] = [];
  for (const member of ["agent_output", "agent_input"] as const) {
    const payload = verifiedPayload(context, record.capsule_id, member);
    if (!isObject(payload)) continue;
    const capsuleId = record.capsule_id;
    if (payload.result_version === GATE_RESULT_VERSION)
      carriers.push({ capsuleId, member, form: "payload", document: payload });
    else if (
      member === "agent_input" &&
      !inline &&
      payload.record_type === GATE_RESULT_RECORD_TYPE
    )
      carriers.push({
        capsuleId,
        member,
        form: "book",
        document: payload.statement,
      });
  }
  return carriers;
}

/** What a root with no carrier carries instead (Go view.notResult). */
export function notResultOf(
  context: VerifiedBundleContext,
  root: RecordWithId,
): NotResult {
  const inline = root[RECORD_HEADER_MEMBER];
  if (Object.hasOwn(root, RECORD_HEADER_MEMBER)) {
    const recordType = isObject(inline) ? inline.record_type : undefined;
    return {
      reason: "other_record_type",
      headerMember: RECORD_HEADER_MEMBER,
      ...(typeof recordType === "string" && recordType !== ""
        ? { recordType }
        : {}),
    };
  }
  const id = root.capsule_id;
  const resolution = (member: DisclosureField) =>
    context.resolvedDisclosures.get(id)?.[member];
  const disclosed = (member: DisclosureField) =>
    resolution(member)?.state === "disclosed";
  if (!disclosed("agent_output") && !disclosed("agent_input"))
    return { reason: "nothing_disclosed" };
  const input = verifiedPayload(context, id, "agent_input");
  if (isObject(input) && typeof input.record_type === "string")
    return {
      reason: "other_record_type",
      headerMember: "agent_input",
      ...(input.record_type === "" ? {} : { recordType: input.record_type }),
    };
  for (const member of ["agent_output", "agent_input"] as const) {
    const payload = verifiedPayload(context, id, member);
    if (isObject(payload) && typeof payload.spec_version === "string")
      return {
        reason: "other_document",
        member,
        specVersion: payload.spec_version,
      };
  }
  return { reason: "no_carrier" };
}

/** An empty or missing record_type reads as none, in both languages. */
function describe(notResult: NotResult): string {
  return notResult.reason === "other_record_type"
    ? `${notResult.headerMember} is a book record header ${notResult.recordType === undefined ? "with no record_type" : `of record_type ${JSON.stringify(notResult.recordType)}`}, not ${JSON.stringify(GATE_RESULT_RECORD_TYPE)}`
    : `no disclosed member carries an ${GATE_RESULT_VERSION} document or an ${GATE_RESULT_RECORD_TYPE} record header`;
}

/** True when the context's verified root discloses a carrier, whatever the document's shape (Go CarriesResult). */
export function rootCarriesResult(context: VerifiedBundleContext): boolean {
  const record =
    context.root === undefined
      ? undefined
      : context.recordIndex.get(context.root);
  return record !== undefined && gateCarriers(context, record).length > 0;
}

/**
 * The gate (Go RootOf): the root record, the member and form carrying its
 * Result, and the document; throws `RootGateError` otherwise. It does not
 * validate the document beyond requiring a book statement to be an object.
 */
export function resultRootGate(context: VerifiedBundleContext): GateRoot {
  const bundle = context.bundle;
  // An absent `disclosures` is an empty one, as the producer writes it and
  // the verifier reads it; a present one must be an object.
  if (
    !isObject(bundle) ||
    !Array.isArray(bundle.records) ||
    (Object.hasOwn(bundle, "disclosures") && !isObject(bundle.disclosures))
  )
    throw new RootGateError(
      "bundle must contain a records array, and disclosures must be an object when present",
      "bundle_malformed",
      undefined,
    );
  const id = context.root;
  const root = id === undefined ? undefined : context.recordIndex.get(id);
  if (root === undefined) {
    const supplied =
      id !== undefined &&
      bundle.records.some(
        (record) => isObject(record) && record.capsule_id === id,
      );
    throw new RootGateError(
      supplied ? "root record failed verification" : "root record not supplied",
      supplied ? "root_failed_verification" : "root_not_supplied",
      id,
    );
  }
  const found = gateCarriers(context, root);
  const carried = found[0];
  if (carried === undefined) {
    const notResult = notResultOf(context, root);
    throw new RootGateError(
      `root is not a Result v0: ${describe(notResult)}`,
      "not_result",
      root.capsule_id,
      notResult,
    );
  }
  // One headline document per root (2026-09-28): the root carries exactly
  // one Result v0, in one member, and no other record in the bundle
  // carries one. A second candidate anywhere is an error, never a choice.
  if (found.length > 1)
    throw new RootGateError(
      `root ${root.capsule_id} carries a Result v0 in both agent_output and agent_input; a bundle has exactly one headline document`,
      "both_members",
      root.capsule_id,
      undefined,
      found,
    );
  const others = context.records
    .filter((record) => record !== root)
    .flatMap((record) => gateCarriers(context, record));
  if (others.length > 0) {
    const ids = [...new Set(others.map((carrier) => carrier.capsuleId))];
    throw new RootGateError(
      `bundle carries ${others.length + 1} Result v0 documents: root ${root.capsule_id} and ${ids.join(", ")}; a bundle has exactly one headline document`,
      "second_carrier",
      root.capsule_id,
      undefined,
      others,
    );
  }
  if (!isObject(carried.document))
    throw new RootGateError(
      `root is not a Result v0: agent_input.statement: ${carried.document === undefined ? "absent" : "not an object"} on the ${GATE_RESULT_RECORD_TYPE} record header`,
      "statement_missing",
      root.capsule_id,
    );
  return {
    record: root,
    member: carried.member,
    form: carried.form,
    document: carried.document,
  };
}
