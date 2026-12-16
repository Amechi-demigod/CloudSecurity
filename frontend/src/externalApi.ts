// Typed client for the Attack surface & pre-ASV module (backend app/external, docs/ATTACK_SURFACE.md).
// Pre-ASV only: nothing here is an ASV scan report or an Attestation of Scan Compliance.
import { BASE, request } from "./api";

export type ExtSeverity = "critical" | "high" | "medium" | "low" | "info";
export type ExtStatus = "open" | "resolved" | "accepted" | "disputed";
export type ExtResult = "pass" | "fail" | null;

export interface ExtProof {
  txt_name: string;
  txt_value: string;
  txt_name_alt: string;
  file_url: string;
  file_content: string;
}

export interface ExtTarget {
  id: string;
  kind: "domain" | "ip" | "cidr";
  value: string;
  verified: boolean;
  verified_method: string | null;
  verified_at: string | null;
  verified_detail: string | null;
  last_check_at: string | null;
  last_check_error: string | null;
  approval_status: "none" | "requested" | "approved" | "rejected";
  approval_note: string | null;
  attested_by: string | null;
  attestation: string | null;
  attested_at: string | null;
  default_password_checks: boolean;
  consent_by: string | null;
  consent_at: string | null;
  window_start_hour: number | null;
  window_end_hour: number | null;
  /** quick | standard | deep (deep is not available yet). */
  scan_profile: ExtScanProfile;
  created_at: string;
  proof: ExtProof | null;
  /** Domains: verified | checking (re-checked every minute for 2 days) | stopped (the 2 days passed). */
  check_state: "verified" | "checking" | "stopped" | null;
  next_check_at: string | null;
  verify_until: string | null;
  last_check_reason: "wrong_code" | "not_found" | "no_answer" | "wrong_name" | null;
  /** The DNS host recognised from the NS records; null when unknown. */
  dns_provider: string | null;
  scan_on_verify: boolean;
  created_by: string | null;
  /** The server's clock when the row was built (for countdowns). */
  server_time: string;
}

export type ExtScanProfile = "quick" | "standard" | "deep";

export interface ExtScan {
  id: string;
  trigger: string;
  status: "running" | "succeeded" | "failed" | "partial";
  started_at: string;
  finished_at: string | null;
  started_by: string | null;
  hosts: number;
  open_ports: number;
  new_hosts: number;
  findings_open: number;
  result: ExtResult;
  targets: string[];
  skipped: { value: string; reason: string }[];
  message: string;
  /** Set by GET /scans: what the scan changed (null for scans from before this was kept) and whether it was the first. */
  changes?: { new: number; fixed: number; reopened: number } | null;
  first?: boolean;
}

/** One finding in "what changed". */
export interface ExtChangeRow {
  id: string;
  ref: string;
  severity: ExtSeverity;
  title: string;
  host: string;
  port: number | null;
}

/** GET /scans/{id}/changes */
export interface ExtScanChanges {
  scan: ExtScan;
  compared_with: { id: string; started_at: string } | null;
  history_available: boolean;
  history_since: string;
  counts: { new: number; fixed: number; reopened: number; still_open: number; new_systems: number };
  new: ExtChangeRow[];
  fixed: ExtChangeRow[];
  reopened: ExtChangeRow[];
  new_systems: string[];
}

export interface ExtOverview {
  hosts: number;
  open_ports: number;
  new_since_last_scan: number;
  open_findings: number;
  failing_findings: number;
  by_severity: Record<ExtSeverity, number>;
  result: ExtResult;
  result_label: string;
  last_scan: ExtScan | null;
  running: boolean;
  schedule: { enabled: boolean; interval_hours: number; next_scan_at: string | null };
  scope: { text: string; confirmed_by: string | null; confirmed_at: string | null };
  limits: { max_targets: number; max_cidr_addresses: number };
  disclaimer: string;
}

export interface ExtHost {
  id: string;
  host: string;
  ip: string | null;
  ports: { port: number; service: string; banner: string; product: string | null; version: string | null }[];
  software: { product: string; version: string; port: number }[];
  tls_summary: string | null;
  asset_id: string | null;
  active: boolean;
  first_seen: string;
  last_seen: string;
  findings: number;
}

export interface ExtFinding {
  id: string;
  ref: string;
  check_id: string;
  title: string;
  severity: ExtSeverity;
  cvss: number;
  vector: string | null;
  cwe: string | null;
  cve_id: string | null;
  host: string;
  ip: string | null;
  port: number | null;
  url: string | null;
  status: ExtStatus;
  first_seen: string;
  last_seen: string;
  resolved_at: string | null;
  auto_fail: boolean;
  dos_only: boolean;
  fails: boolean;
  exempt?: boolean;
  service?: string | null;
  special_note: string | null;
  fix_due: string | null;
  overdue_days: number | null;
  days_left: number | null;
  /** The scanner's severity, when the team changed it ("High → Low"). */
  original_severity?: ExtSeverity | null;
  override_id?: string | null;
}

export type ExtFindingFilter = {
  status?: string;
  severity?: string;
  host?: string;
  pre_asv?: string;
  target?: string;
  q?: string;
  sort?: string;
  dir?: string;
};

export type ExtPreAsv = "fail" | "pass" | "exception" | null;

/** One affected finding inside a group (host:port). */
export interface ExtGroupMember {
  id: string;
  ref: string;
  host: string;
  port: number | null;
  status: ExtStatus;
  severity: ExtSeverity;
  cvss: number;
  fails: boolean;
  auto_fail: boolean;
  exempt: boolean;
  pre_asv: ExtPreAsv;
  fix_due: string | null;
  overdue_days: number | null;
  days_left: number | null;
}

/** One row per check over the whole filtered result. */
export interface ExtFindingGroup {
  check_id: string;
  title: string;
  severity: ExtSeverity;
  cvss: number;
  affected: number;
  hosts: number;
  pre_asv: ExtPreAsv;
  auto_fail: boolean;
  status_counts: Record<"open" | "disputed" | "accepted" | "resolved", number>;
  fix_due: string | null;
  overdue_days: number | null;
  days_left: number | null;
  first_seen: string;
  last_seen: string;
  findings: ExtGroupMember[];
}

export interface ExtDispute {
  id: string;
  finding_id: string;
  kind: "false_positive" | "compensating_control";
  reason: string;
  submitted_by: string;
  submitted_at: string;
  status: "pending" | "accepted" | "rejected";
  reviewed_by: string | null;
  review_note: string | null;
  ref?: string;
  title?: string;
  host?: string;
  severity?: string;
  cvss?: number;
  organization?: string;
  fail_reason?: string | null;
}

export interface ExtFindingDetail extends ExtFinding {
  detail: {
    description: string;
    impact: string;
    steps: string[];
    fix: Record<string, string>;
    references: string[];
    compliance: Record<string, string[]>;
  };
  evidence: Record<string, unknown>;
  status_note: string | null;
  fail_reason: string | null;
  sla_basis: string | null;
  disputes: ExtDispute[];
  /** The active accepted risk / severity change that covers this finding. */
  override: RiskOverride | null;
}

export interface ExtReportData {
  title: string;
  disclaimer: string;
  generated_at: string;
  customer: { name: string };
  scan: { id: string; started_at: string; finished_at: string | null; trigger: string; targets: string[]; skipped: unknown[] } | null;
  result: ExtResult;
  result_label: string;
  rules: { rule: string; result: string }[];
  components: { host: string; ip: string | null; ports: number[]; failing: number; findings: number; result: string }[];
  vulnerabilities: {
    ref: string; title: string; host: string; ip: string | null; port: number | null; severity: string; cvss: number;
    result: string; reason: string | null; exception: { kind: string; reason: string; reviewed_by: string; note: string } | null;
    override?: { kind: string; reason: string; by: string; until: string; new_severity: string | null; from_severity: string | null } | null;
  }[];
  special_notes: { key: string; label: string; items: { host: string; port: number | null; item: string }[] }[];
  exceptions: unknown[];
  scope: { text: string; confirmed_by: string | null; confirmed_at: string | null };
}

export interface ExtReportRow {
  id: string;
  scan_id: string | null;
  generated_at: string;
  generated_by: string | null;
  result: string;
  result_label: string;
}

export interface ExtApproval extends ExtTarget {
  organization_id: string;
  organization: string;
}

/** An accepted risk or a severity change that ends on a date (backend app/services/risk_overrides.py). */
export interface RiskOverride {
  id: string;
  area: "external" | "vulnerability";
  kind: "accept" | "severity";
  new_severity: string | null;
  from_severity: string | null;
  scope: "this" | "all";
  title: string;
  where: string;
  reason: string;
  created_by: string;
  created_at: string;
  until: string;
  days_left: number;
  ending_soon: boolean;
  ended_at: string | null;
  ended_by: string | null;
  end_reason: "expired" | "ended" | null;
  finding_id: string | null;
  vulnerability_id: string | null;
  cve_id: string | null;
}

/** What "Handle this finding" sends. */
export interface OverrideBody {
  kind: "accept" | "severity";
  new_severity?: string;
  scope: "this" | "all";
  reason: string;
  until: string;
}

export type OverrideView = "active" | "ending" | "ended";

const j = (body: unknown) => ({ body: JSON.stringify(body) });
const qs = (p: Record<string, string | undefined>) => {
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(p)) if (v) u.set(k, v);
  const s = u.toString();
  return s ? `?${s}` : "";
};

export const externalApi = {
  overview: () => request<ExtOverview>("/api/external/overview"),
  targets: () => request<ExtTarget[]>("/api/external/targets"),
  addTarget: (value: string, scan_on_verify = false) => request<ExtTarget>("/api/external/targets", { method: "POST", ...j({ value, scan_on_verify }) }),
  checkAgain: (id: string) =>
    request<{ verified: boolean; error?: string; reason?: string; target: ExtTarget }>(`/api/external/targets/${id}/check-again`, { method: "POST" }),
  setScanOnVerify: (id: string, enabled: boolean) => request<ExtTarget>(`/api/external/targets/${id}/scan-on-verify`, { method: "PUT", ...j({ enabled }) }),
  removeTarget: (id: string) => request<void>(`/api/external/targets/${id}`, { method: "DELETE" }),
  verify: (id: string) =>
    request<{ verified: boolean; method?: string; error?: string; reason?: string; target: ExtTarget }>(`/api/external/targets/${id}/verify`, { method: "POST" }),
  requestApproval: (id: string, attestation: string) =>
    request<ExtTarget>(`/api/external/targets/${id}/request-approval`, { method: "POST", ...j({ attestation }) }),
  setDefaultPasswords: (id: string, enabled: boolean, consent: boolean) =>
    request<ExtTarget>(`/api/external/targets/${id}/default-passwords`, { method: "PUT", ...j({ enabled, consent }) }),
  setWindow: (id: string, start_hour: number | null, end_hour: number | null) =>
    request<ExtTarget>(`/api/external/targets/${id}/window`, { method: "PUT", ...j({ start_hour, end_hour }) }),
  setScanProfile: (id: string, scan_profile: ExtScanProfile) =>
    request<ExtTarget>(`/api/external/targets/${id}/scan-profile`, { method: "PUT", ...j({ scan_profile }) }),
  setScope: (text: string, confirm: boolean) => request<ExtOverview["scope"]>("/api/external/scope", { method: "PUT", ...j({ text, confirm }) }),
  setSchedule: (enabled: boolean | null, interval_hours: number | null) =>
    request<ExtOverview["schedule"]>("/api/external/schedule", { method: "PUT", ...j({ enabled, interval_hours }) }),
  scans: () => request<ExtScan[]>("/api/external/scans"),
  scanChanges: (id: string) => request<ExtScanChanges>(`/api/external/scans/${id}/changes`),
  scanChangesPdfUrl: (id: string) => `${BASE}/api/external/scans/${id}/changes.pdf`,
  scanNow: () => request<ExtScan>("/api/external/scans", { method: "POST" }),
  scanTarget: (id: string) => request<ExtScan>(`/api/external/targets/${id}/scan`, { method: "POST" }),
  hosts: () => request<ExtHost[]>("/api/external/hosts"),
  findings: (p: ExtFindingFilter = {}) => request<ExtFinding[]>(`/api/external/findings${qs(p)}`),
  findingsGrouped: (p: ExtFindingFilter = {}) => request<ExtFindingGroup[]>(`/api/external/findings/grouped${qs(p)}`),
  finding: (id: string) => request<ExtFindingDetail>(`/api/external/findings/${id}`),
  /** Accept the risk, or change the severity, until a date. */
  handleFinding: (id: string, body: OverrideBody) => request<ExtFindingDetail>(`/api/external/findings/${id}/accept-risk`, { method: "POST", ...j(body) }),
  reopen: (id: string) => request<ExtFindingDetail>(`/api/external/findings/${id}/reopen`, { method: "POST" }),
  dispute: (id: string, kind: ExtDispute["kind"], reason: string) =>
    request<ExtFindingDetail>(`/api/external/findings/${id}/dispute`, { method: "POST", ...j({ kind, reason }) }),
  retest: (id: string) => request<ExtScan>(`/api/external/findings/${id}/retest`, { method: "POST" }),
  findingPdfUrl: (id: string) => `${BASE}/api/external/findings/${id}/pdf`,
  reports: () => request<ExtReportRow[]>("/api/external/reports"),
  preview: () => request<ExtReportData>("/api/external/report/preview"),
  report: (id: string) => request<ExtReportData>(`/api/external/reports/${id}`),
  generateReport: () => request<ExtReportRow>("/api/external/reports", { method: "POST" }),
  reportPdfUrl: (id: string) => `${BASE}/api/external/reports/${id}/pdf`,
  // Platform owners
  platformApprovals: () => request<ExtApproval[]>("/api/platform/external/approvals"),
  decideApproval: (id: string, approve: boolean, note: string) =>
    request<ExtTarget>(`/api/platform/external/approvals/${id}/decide`, { method: "POST", ...j({ approve, note }) }),
  platformDisputes: () => request<ExtDispute[]>("/api/platform/external/disputes"),
  decideDispute: (id: string, approve: boolean, note: string) =>
    request<ExtDispute>(`/api/platform/external/disputes/${id}/decide`, { method: "POST", ...j({ approve, note }) }),
};

// ---- Accepted risks and overrides (backend app/api/risk_overrides.py) ----
export const riskOverridesApi = {
  list: (view: OverrideView, area?: string) =>
    request<{ counts: Record<OverrideView, number>; items: RiskOverride[] }>(`/api/risk-overrides${qs({ view, area })}`),
  extend: (id: string, until: string) => request<RiskOverride>(`/api/risk-overrides/${id}/extend`, { method: "POST", ...j({ until }) }),
  end: (id: string) => request<RiskOverride>(`/api/risk-overrides/${id}/end`, { method: "POST" }),
  /** Handle one vulnerability: this device only, or the CVE everywhere. */
  handleVulnerability: (id: string, body: OverrideBody) =>
    request<RiskOverride>(`/api/vulnerabilities/${encodeURIComponent(id)}/override`, { method: "POST", ...j(body) }),
};

// ---- Reputation checks (backend app/external/reputation, docs/REPUTATION.md) ----
export type RepCategory = "email" | "lookalike" | "blocklist" | "certificate";
export type RepGrade = "A" | "B" | "C" | "D" | "F";

export interface RepLookalike {
  domain: string;
  technique: string;
  a: string[];
  aaaa: string[];
  mx: string[];
}
export interface RepCert {
  issuer: string;
  names: string[];
  name_count: number;
  wildcard: boolean;
  not_before: string;
  not_after: string | null;
}
export interface RepDetails {
  email?: { spf?: string | null; spf_lookups?: number; dmarc?: string | null; dmarc_policy?: string | null; dkim_selectors?: string[]; mx?: string[]; mta_sts?: boolean; tls_rpt?: boolean };
  lookalikes?: { candidates: number; registered: RepLookalike[]; note?: string };
  blocklists?: { enabled: boolean; zones: string[]; listings: unknown[] };
  certificates?: { enabled: boolean; days?: number; count?: number; issuers?: string[]; recent?: RepCert[]; error?: string };
}
export interface RepDomain {
  domain: string;
  score: number | null;
  grade: RepGrade | null;
  counts: Partial<Record<ExtSeverity, number>>;
  last_run_at: string | null;
  last_run_id: string | null;
  details?: RepDetails;
}
export interface RepRun {
  id: string;
  trigger: string;
  status: "running" | "succeeded" | "failed" | "partial";
  started_at: string;
  finished_at: string | null;
  started_by: string | null;
  domains: string[];
  findings_open: number;
  message: string;
}
export interface RepSummary {
  domains: RepDomain[];
  last_run: RepRun | null;
  cooldown_seconds_left: number;
  checks: { blocklists_enabled: boolean; certificate_transparency_enabled: boolean };
}
export interface RepFinding {
  id: string;
  ref: string;
  check_id: string;
  category: RepCategory;
  domain: string;
  title: string;
  severity: ExtSeverity;
  status: "open" | "resolved" | "accepted";
  first_seen: string;
  last_seen: string;
  resolved_at: string | null;
  description: string | null;
  fix: string | null;
  evidence?: Record<string, unknown>;
  status_note?: string | null;
  status_by?: string | null;
}

export const reputationApi = {
  summary: () => request<RepSummary>("/api/external/reputation/domains"),
  domain: (d: string) => request<RepDomain>(`/api/external/reputation/domains/${encodeURIComponent(d)}`),
  findings: (p: { status?: string; domain?: string; category?: string } = {}) => request<RepFinding[]>(`/api/external/reputation/findings${qs(p)}`),
  finding: (id: string) => request<RepFinding>(`/api/external/reputation/findings/${encodeURIComponent(id)}`),
  acceptRisk: (id: string, reason: string) => request<RepFinding>(`/api/external/reputation/findings/${encodeURIComponent(id)}/accept-risk`, { method: "POST", ...j({ reason }) }),
  reopen: (id: string) => request<RepFinding>(`/api/external/reputation/findings/${encodeURIComponent(id)}/reopen`, { method: "POST" }),
  run: (domain?: string) => request<RepRun>("/api/external/reputation/runs", { method: "POST", ...j(domain ? { domain } : {}) }),
};
