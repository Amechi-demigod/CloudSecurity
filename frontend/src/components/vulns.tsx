import { Link } from "react-router-dom";
import { Activity, Bug, Database, Flame, Globe, Moon, type LucideIcon } from "lucide-react";
import { statusLabel } from "../lib/labels";
import type { Vulnerability, VulnStatus } from "../api";
import { fmtAgo, fmtTime, SEV_COLOR, TYPE_LABEL } from "../lib/format";
import { SEV_RANK, useSort, type SortState } from "../lib/useSort";
import { SOURCE_LABEL } from "../lib/vulns";
import { Card, NameCell, None, Pill, PillRow, RiskBar, Table, TextCell, type PillTone } from "./ui";

const cap = (s: string) => s[0].toUpperCase() + s.slice(1);

/** A compact flag: icon + one short word, with the full meaning as tooltip and accessible name. Keeps its boxed look
 * inside tables (other pills there read as dot + text). */
function Flag({ icon: Icon, label, meaning, tone, title }: { icon: LucideIcon; label: string; meaning: string; tone?: PillTone; title?: string }) {
  return (
    <Pill plain boxed tone={tone} title={title ?? meaning} ariaLabel={meaning}>
      <Icon aria-hidden className="h-3 w-3 shrink-0" />
      {label}
    </Pill>
  );
}

/** Flags on one line, most telling first (Exploited / Exploit, Internet, In use / Dormant, Data); the cell cuts them off
 * rather than wrapping, and the tooltip lists them all. */
function RuntimeContext({ v }: { v: Vulnerability }) {
  const exploited = v.kev ? <Flag icon={Flame} tone="critical" label="Exploited" meaning="Being exploited by attackers (CISA KEV)" /> : null;
  if (v.device_id) return exploited ? <PillRow>{exploited}</PillRow> : <None />;
  const sensorSeen = v.in_use_source === "sensor" && v.in_use_last_seen ? `Software is running (seen by runtime sensor ${new Date(v.in_use_last_seen).toLocaleString()})` : undefined;
  return (
    <PillRow>
      {exploited ?? (v.exploit_available && <Flag icon={Bug} tone="medium" label="Exploit" meaning="Public exploit code exists" />)}
      {v.internet_exposed && <Flag icon={Globe} tone="critical" label="Internet" meaning="Reachable from the internet" />}
      {v.in_use ? (
        <Flag icon={Activity} tone="high" label="In use" meaning="Software is running" title={sensorSeen} />
      ) : (
        <Flag icon={Moon} label="Dormant" meaning="Installed but not running" />
      )}
      {v.sensitive_data_access && <Flag icon={Database} tone="high" label="Data" meaning="Holds or reaches sensitive data" />}
    </PillRow>
  );
}

/** "CVSS 7.5" under the risk bar ("CVSS –" when missing). */
export function CvssNote({ cvss, title, inline }: { cvss: number | null | undefined; title?: string; inline?: boolean }) {
  return (
    <div className={inline ? "text-xs text-ink-3" : "mt-0.5 text-[11px] leading-tight text-ink-3"} title={title}>
      CVSS {cvss == null ? "–" : cvss.toFixed(1)}
    </div>
  );
}

/** Vulnerability rows for cloud assets, sensor hosts and endpoint devices. */
export function VulnTable({
  rows,
  onAsset,
  showTarget = true,
  serverSort,
  onHandle,
}: {
  rows: Vulnerability[];
  onAsset?: (assetId: string) => void;
  showTarget?: boolean;
  /** Analysts: opens "Handle this finding" (accept the risk or change the severity, until a date) for a row. */
  onHandle?: (v: Vulnerability) => void;
  /** When the API sorts the whole result (the Vulnerabilities page) its sort state is passed in; otherwise the loaded rows sort here. */
  serverSort?: { sort: SortState; onSort: (key: string) => void };
}) {
  const local = useSort(
    serverSort ? [] : rows,
    {
      priority: (v) => SEV_RANK[v.priority] ?? 0,
      cve: (v) => v.cve_id,
      software: (v) => v.package,
      affected: (v) => v.device_name ?? v.asset_name ?? "",
      cvss: (v) => v.cvss,
      risk: (v) => v.risk_score,
      fixed: (v) => v.fixed_version,
    },
    { key: "risk", dir: "desc" },
    { priority: "desc", cvss: "desc", risk: "desc" },
    "vuln_sort",
  );
  const sorted = serverSort ? { ...serverSort, rows } : local;
  const head = [
    { label: "CVE", sort: "cve", w: 260 },
    { label: "Severity", sort: "priority", w: 110 },
    { label: "Software", sort: "software", w: 190 },
    ...(showTarget ? [{ label: "Affected", sort: "affected", w: 200 }] : []),
    { label: "Flags", key: "flags", w: 300 },
    { label: "Risk", sort: "risk", w: 170 },
    { label: "Fix", sort: "fixed", w: 130 },
  ];
  return (
    <Table tableId="vulns-6" head={head} sort={sorted.sort} onSort={sorted.onSort} noun="vulnerabilities" pageSize={50} rowCount={rows.length}>
      {sorted.rows.map((v) => (
        <tr key={v.id} className={`hover:bg-surface-2 ${v.status === "resolved" ? "opacity-60" : ""}`}>
          <td className="px-3 py-2">
            <div className="min-w-0">
              <Link className="block truncate font-mono text-sm font-semibold text-ink hover:text-accent hover:underline" to={`/vulnerabilities/${encodeURIComponent(v.cve_id)}`} title={`Details and how to fix ${v.cve_id}`}>
                {v.cve_id}
              </Link>
              <span className="block truncate text-xs text-ink-3" title={v.title}>
                {v.title}
              </span>
            </div>
          </td>
          <td className="px-3 py-2">
            <PillRow>
              <span className="inline-flex items-center gap-1.5">
                <span aria-hidden className="h-2 w-2 shrink-0 rounded-full" style={{ background: SEV_COLOR[v.priority] }} />
                {cap(v.priority)}
              </span>
              {v.status === "resolved" && <Pill tone="good" title={v.resolved_at ? fmtTime(v.resolved_at) : undefined}>{statusLabel("resolved")}</Pill>}
              {v.status === "accepted" && <Pill tone="info" title="Accepted risk: not counted as open, until its end date">Accepted</Pill>}
              {v.original_severity && (
                <Pill title="Severity changed by your team, until its end date">{`${cap(v.original_severity)} → ${cap(v.severity)}`}</Pill>
              )}
            </PillRow>
          </td>
          <td className="px-3 py-2">
            <NameCell name={v.package} sub={[v.version, v.source ? SOURCE_LABEL[v.source] ?? v.source : ""].filter(Boolean).join(" · ")} />
          </td>
          {showTarget && (
            <td className="px-3 py-2">
              {v.device_id ? (
                <div className="min-w-0">
                  <Link className="block truncate font-semibold text-ink hover:text-accent hover:underline" to={`/devices/${encodeURIComponent(v.device_id)}`} title={v.device_name ?? v.device_id}>
                    {v.device_name ?? v.device_id}
                  </Link>
                  <span className="block text-xs text-ink-3">Computer</span>
                </div>
              ) : (
                <NameCell name={v.asset_name ?? v.asset_id ?? ""} sub={TYPE_LABEL[v.asset_type ?? ""] ?? v.asset_type} onOpen={v.asset_id ? () => onAsset?.(v.asset_id as string) : undefined} />
              )}
            </td>
          )}
          <td className="px-3 py-2">
            <RuntimeContext v={v} />
          </td>
          <td className="px-3 py-2">
            <div className="flex items-center gap-2">
              <RiskBar value={v.risk_score} />
              <CvssNote inline cvss={v.cvss} title={`${v.original_severity ? `${v.original_severity} changed to ${v.severity}` : v.severity}${v.epss != null ? ` · ${(v.epss * 100).toFixed(0)}% chance of being exploited in the next 30 days` : ""}`} />
            </div>
          </td>
          <td className="px-3 py-2">
            <div className="flex items-baseline gap-2">
            {v.fixed_version ? <TextCell mono>{v.fixed_version}</TextCell> : <None />}
            {onHandle && v.status === "open" && !v.override_id && (
              <button type="button" className="shrink-0 text-xs font-medium text-accent hover:underline focus:outline-none focus-visible:ring-2 focus-visible:ring-accent" onClick={() => onHandle(v)} aria-label={`Handle ${v.cve_id}`}>
                Handle
              </button>
            )}
            </div>
          </td>
        </tr>
      ))}
    </Table>
  );
}

/** Data sources and how fresh they are ("feed last updated ..."), with errors. */
export function FeedStatus({ status }: { status: VulnStatus }) {
  return (
    <Card title="Data sources">
      {!status.enabled && <p className="mb-2 text-sm text-sev-high">Vulnerability matching is disabled (VULN_MATCHING_ENABLED=false).</p>}
      <ul className="space-y-2 text-sm">
        {status.feeds.map((f) => (
          <li key={f.feed} className="flex flex-wrap items-baseline justify-between gap-2">
            <span>
              {f.label} <span className="text-[11px] text-ink-3">({f.host})</span>
            </span>
            <span className="text-xs">
              {f.last_success_at ? (
                <span className="text-ink-2" title={fmtTime(f.last_success_at)}>
                  updated {fmtAgo(f.last_success_at)}
                  {f.items != null ? ` · ${f.items.toLocaleString()} entries` : ""}
                </span>
              ) : (
                <span className="text-ink-3">never updated</span>
              )}
              {f.last_error && (
                <span className="ml-2 text-sev-high" title={f.last_error}>
                  last attempt failed{f.last_attempt_at ? ` ${fmtAgo(f.last_attempt_at)}` : ""}
                </span>
              )}
            </span>
          </li>
        ))}
      </ul>
      <p className="mt-3 text-[11px] text-ink-3">
        Devices matched: {status.devices.matched}/{status.devices.total}
        {status.devices.pending ? ` (${status.devices.pending} queued)` : ""} · Linux hosts matched: {status.assets.matched}/{status.assets.total} ·
        re-matched every {status.rematch_interval_hours} h · NVD API key {status.nvd_api_key_configured ? "configured" : "not configured (slower, rate-limited)"}
      </p>
    </Card>
  );
}
