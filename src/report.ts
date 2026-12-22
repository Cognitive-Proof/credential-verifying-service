/** Result types shared by every stage, and the text renderer used by the CLI. */

export type StageName = "identify" | "proof" | "authorization" | "conformance" | "trustList" | "validity" | "status";

export const STAGE_ORDER: StageName[] = ["identify", "proof", "authorization", "conformance", "trustList", "validity", "status"];

export const STAGE_TITLES: Record<StageName, string> = {
  identify: "Identify credential type",
  proof: "W3C proof (signature)",
  authorization: "Issuer authorization (TRQP)",
  conformance: "Data conformance (SHACL)",
  trustList: "Signer certificate / trust list",
  validity: "Validity period",
  status: "Revocation status",
};

export type StageStatus = "pass" | "fail" | "indeterminate" | "skipped";

export interface StageResult {
  status: StageStatus;
  /** Machine-readable error code; present when status is not "pass". */
  code?: string;
  /** One-sentence human explanation of what went wrong (or what was confirmed). */
  message?: string;
  /** Evidence: what was checked, against what, and the raw reason. */
  detail?: Record<string, unknown>;
  /** Non-fatal notes, e.g. checks this version does not perform. */
  warnings?: string[];
}

export interface VerificationReport {
  verified: boolean;
  credentialType: string | null;
  issuer: string | null;
  issuanceTime: string | null;
  timeSource: string | null;
  checkedAt: string;
  stages: Record<StageName, StageResult>;
  /** The failing / indeterminate stages, in pipeline order, for a quick read. */
  errors: Array<{ stage: StageName; status: StageStatus; code?: string; message?: string }>;
}

/** Thrown inside a stage to end it with a specific failure. */
export class StageFailure extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly detail: Record<string, unknown> = {},
    readonly status: "fail" | "indeterminate" = "fail",
  ) {
    super(message);
  }
}

/** Turns anything a stage threw into its result. */
export function toResult(e: unknown): StageResult {
  if (e instanceof StageFailure) {
    const r: StageResult = { status: e.status, code: e.code, message: e.message };
    if (Object.keys(e.detail).length) r.detail = e.detail;
    return r;
  }
  return { status: "fail", code: "INTERNAL_ERROR", message: `Unexpected error: ${(e as Error)?.message ?? String(e)}` };
}

export function pass(message?: string, detail?: Record<string, unknown>, warnings?: string[]): StageResult {
  const r: StageResult = { status: "pass" };
  if (message) r.message = message;
  if (detail && Object.keys(detail).length) r.detail = detail;
  if (warnings && warnings.length) r.warnings = warnings;
  return r;
}

export function skipped(dependsOn: StageName[], why: string): StageResult {
  return {
    status: "skipped",
    code: "DEPENDENCY_FAILED",
    message: `Not run: ${why}`,
    detail: { dependsOn },
  };
}

const MARK: Record<StageStatus, string> = { pass: "✓", fail: "✗", indeterminate: "?", skipped: "-" };

/** Plain-text rendering, one line per stage plus indented detail for anything that did not pass. */
export function renderText(report: VerificationReport): string {
  const lines: string[] = [];
  lines.push(report.verified ? "VERIFIED" : "NOT VERIFIED");
  if (report.credentialType) lines.push(`  type:    ${report.credentialType}`);
  if (report.issuer) lines.push(`  issuer:  ${report.issuer}`);
  if (report.issuanceTime) lines.push(`  issued:  ${report.issuanceTime} (${report.timeSource})`);
  lines.push("");
  for (const name of STAGE_ORDER) {
    const s = report.stages[name];
    const head = `${MARK[s.status]} ${STAGE_TITLES[name].padEnd(34)} ${s.status.toUpperCase()}${s.code && s.status !== "pass" ? `  [${s.code}]` : ""}`;
    lines.push(head);
    if (s.status !== "pass" && s.message) lines.push(`    ${s.message}`);
    if (s.status === "fail" || s.status === "indeterminate") {
      for (const [k, v] of Object.entries(s.detail ?? {})) {
        lines.push(`    ${k}: ${typeof v === "string" ? v : JSON.stringify(v, null, 0)}`);
      }
    }
    for (const w of s.warnings ?? []) lines.push(`    note: ${w}`);
  }
  return lines.join("\n");
}
