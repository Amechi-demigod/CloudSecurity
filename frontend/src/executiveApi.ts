// Typed client for /api/reports/executive (the executive report: on-screen data, PDF, scheduled emails).
// See docs/EXECUTIVE_REPORT.md.
import { BASE, qs, request } from "./api";

export type ReportPeriod = "daily" | "weekly" | "monthly" | "quarterly";
export const PERIODS: { value: ReportPeriod; label: string }[] = [
  { value: "daily", label: "Day" },
  { value: "weekly", label: "Week" },
  { value: "monthly", label: "Month" },
  { value: "quarterly", label: "Quarter" },
];
export const PERIOD_NAME: Record<ReportPeriod, string> = { daily: "Daily", weekly: "Weekly", monthly: "Monthly", quarterly: "Quarterly" };
export const WEEKDAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];

export interface TopRisk {
  title: string;
  why: string;
  who: string;
  severity: "critical" | "high" | "medium" | "low";
}

export interface ExecutiveReport {
  organization: string;
  brand: string;
  generated_at: string;
  modules: string[];
  period: { key: ReportPeriod; name: string; days: number; start: string; end: string; compared_with: string; label: string };
  headline: { text: string; score: number | null; delta: number | null; direction: "better" | "worse" | "same" | "unknown"; level: string | null; explain: string };
  top_risks: TopRisk[];
  changes: { compared_with: string; comparison_available: boolean; improved: string[]; worse: string[]; notes: string[]; explain: string };
  coverage: { lines: string[]; data: Record<string, number>; explain: string };
  compliance?: { frameworks: { name: string; score: number | null; coverage: number | null; failing: number }[]; disclaimer: string; explain: string };
  exposure?: {
    findings: Record<string, number>;
    total: number;
    domains: { domain: string; grade: string | null; score: number | null; meaning: string; open_issues: number }[];
    lines: string[];
    explain: string;
  };
  overdue?: { total: number; open: number; by_severity: Record<string, number>; oldest_days: number; lines: string[]; explain: string };
  next_steps: string[];
}

export type ReportVersion = "summary" | "full";
export const VERSIONS: { value: ReportVersion; label: string }[] = [
  { value: "summary", label: "Summary" },
  { value: "full", label: "Full" },
];

export interface ThemeCell {
  text: string;
  sub: string | null;
  mono: boolean;
  tone: "bad" | "good" | "warn" | null;
  bold: boolean;
}

export interface ReportTheme {
  id: string;
  key: string;
  severity: "critical" | "high" | "medium";
  title: string;
  areas: string[];
  affected: { count: number; noun: string };
  found_by: string[];
  effort: string;
  open_since_label: string | null;
  open_days: number | null;
  owner: { name: string; source: string | null; split: Record<string, number> };
  since_last: { state: "no_baseline" | "untracked" | "tracked"; text: string; tone: "bad" | "good" | null; new: number | null; fixed: number | null; unchanged: number | null; last: number | null };
  short: string;
  evidence: { caption: string; columns: string[]; rows: ThemeCell[][]; total: number; more: number };
  plan: { when: "today" | "this_week" | "this_quarter"; text: string; effort: string; owner: string }[];
}

export interface FullReport {
  version: "full";
  organization: string;
  brand: string;
  generated_at: string;
  modules: string[];
  period: ExecutiveReport["period"];
  headline: ExecutiveReport["headline"];
  report_id: string;
  themes: ReportTheme[];
  funnel: { all: number; serious: number; rest: number; internet_facing: number; not_reachable: number; shortlist: number | null };
  coverage: { blind: string[] };
  plan: { steps: { when: string; text: string; owner: string; theme: string }[]; owners: { name: string; count: number }[] };
  sections: { title: string; note: string; pages: number; from: number; to: number; severity?: Record<string, number> }[];
  pages_estimate: number;
  severity_count: Record<string, number>;
  changes_page: { comparison_available: boolean; message: string | null };
}

export interface Recipient {
  id: string;
  kind: "admin" | "external";
  user_id: string | null;
  name: string;
  email: string;
  job_title: string | null;
  state: "active" | "unsubscribed" | "not_admin";
}

export interface Subscription {
  id: string;
  name: string;
  enabled: boolean;
  frequency: ReportPeriod;
  day: number;
  hour: number;
  version: ReportVersion;
  next_run_at: string | null;
  last_run_at: string | null;
  last_status: "sent" | "partial" | "failed" | null;
  last_error: string | null;
  recipients: Recipient[];
}

export interface SubscriptionBody {
  name: string;
  enabled: boolean;
  frequency: ReportPeriod;
  day: number;
  hour: number;
  version: ReportVersion;
}

export type RecipientBody = { kind: "admin"; user_id: string } | { kind: "external"; name: string; email: string; job_title?: string };

const B = "/api/reports/executive";
const json = (b: unknown) => JSON.stringify(b);

export const executiveApi = {
  report: (period: ReportPeriod) => request<ExecutiveReport>(`${B}${qs({ period })}`),
  fullReport: (period: ReportPeriod) => request<FullReport>(`${B}${qs({ period, version: "full" })}`),
  pdfUrl: (period: ReportPeriod, version: ReportVersion = "summary") => `${BASE}${B}/pdf${qs({ period, version })}`,
  subscriptions: () =>
    request<{ items: Subscription[]; mail_configured: boolean; max_subscriptions: number; max_recipients: number; admins: { id: string; name: string; email: string }[] }>(`${B}/subscriptions`),
  create: (b: SubscriptionBody) => request<Subscription>(`${B}/subscriptions`, { method: "POST", body: json(b) }),
  update: (id: string, b: Partial<SubscriptionBody>) => request<Subscription>(`${B}/subscriptions/${id}`, { method: "PATCH", body: json(b) }),
  remove: (id: string) => request<void>(`${B}/subscriptions/${id}`, { method: "DELETE" }),
  addRecipient: (id: string, b: RecipientBody) => request<Subscription>(`${B}/subscriptions/${id}/recipients`, { method: "POST", body: json(b) }),
  removeRecipient: (id: string, rid: string) => request<Subscription>(`${B}/subscriptions/${id}/recipients/${rid}`, { method: "DELETE" }),
  sendNow: (id: string) => request<{ status: string; sent: number; errors: string[]; subscription: Subscription }>(`${B}/subscriptions/${id}/send`, { method: "POST" }),
};
