import { Link } from "react-router-dom";
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api } from "../../api";
import { BarRows, ChartEmpty, ChartTip, DashCard, KpiTile, LegendKeys, ViewLink } from "../../components/dash";
import SortHeader from "../../components/SortHeader";
import { ErrorNote, SeverityBadge } from "../../components/ui";
import { DATA_STORE_TYPES } from "../../lib/typeGroups";
import { AXIS, bucketLabel, catSegments, dayLabel, GRID, href, sevSegments } from "../../lib/dash";
import { useApi } from "../../lib/useApi";
import { SEV_RANK, useSort } from "../../lib/useSort";
import type { TabProps } from "../Dashboard";
import { TabSkeleton } from "./Skeleton";

/** SSH, RDP and WinRM: the ports the "Open management ports" tile counts. */
const MGMT_PORTS = "22,3389,5985,5986";
const EXPOSED_COLOR = "var(--color-sev-critical)";
const JEWEL_COLOR = "var(--color-cat-3)";

export default function ExposureTab({ range, account }: TabProps) {
  const { data: d, error } = useApi(() => api.dashExposure({ range, account: account || undefined }), [range, account], 60000);
  // "default" keeps the server's order (highest risk first)
  const sorted = useSort(
    d?.paths,
    {
      default: (p) => d?.paths.indexOf(p),
      entry: (p) => p.entry.name,
      path: (p) => p.steps.map((s) => s.name).join(" "),
      target: (p) => p.target.name,
      severity: (p) => SEV_RANK[p.severity] ?? 0,
      steps: (p) => p.steps.length,
    },
    { key: "default", dir: "asc" },
    { severity: "desc", steps: "desc" },
  );
  if (!d) return error ? <ErrorNote error={error} /> : <TabSkeleton />;
  const k = d.kpis;
  const days = d.days;
  const sub = account || undefined;
  const exposure = (p: Record<string, string | undefined> = {}) => href("/exposure", { ...p, subscription: sub });
  const points = d.trend.points.map((p) => ({ ...p, label: bucketLabel(p, d.trend.bucket) }));
  const known = points.filter((p) => p.exposed_assets !== null).length;
  const typeMax = Math.max(1, ...d.by_type.map((t) => t.count));

  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:col-span-12 xl:grid-cols-4">
        <KpiTile
          label="Internet-exposed assets"
          value={k.exposed_assets.value}
          to={exposure()}
          hint="Show internet-exposed assets"
          delta={k.exposed_assets.delta}
          days={days}
          segments={catSegments(k.exposed_assets.parts, (p) => exposure({ type: p.types?.join(",") }))}
        />
        <KpiTile
          label="Open management ports"
          value={k.mgmt_ports.value}
          to={exposure({ port: MGMT_PORTS, level: "open" })}
          hint="Exposed assets with SSH, RDP or WinRM open to the internet"
          delta={k.mgmt_ports.delta}
          days={days}
          segments={catSegments(k.mgmt_ports.parts, (p) => exposure({ port: (p.ports ?? [p.port]).join(","), level: "open" }))}
        />
        <KpiTile
          label="Exposed data stores"
          value={k.data_stores.value}
          to={exposure({ type: DATA_STORE_TYPES.join(",") })}
          hint="Storage, databases and key vaults reachable from the internet"
          delta={k.data_stores.delta}
          days={days}
          segments={catSegments(k.data_stores.parts, (p) => exposure({ type: p.types?.join(",") }))}
        />
        <KpiTile
          label="Paths to crown jewels"
          value={k.crown_jewels.value}
          to={href("/attack-paths", { view: "confirmed" })}
          hint="Confirmed attack paths ending at sensitive data"
          delta={k.crown_jewels.delta}
          days={days}
          segments={sevSegments(k.crown_jewels.parts, (s) => href("/attack-paths", { view: "confirmed", severity: s }))}
        />
      </div>

      <DashCard title="Exposed assets by type" right={<ViewLink to={exposure()} />} className="lg:col-span-6">
        {d.by_type.length === 0 ? (
          <ChartEmpty height="h-48">Nothing is reachable from the internet.</ChartEmpty>
        ) : (
          <BarRows
            max={typeMax}
            labelWidth="9rem"
            rows={d.by_type.map((t) => ({
              key: t.type,
              label: t.label,
              total: t.count,
              segments: [{ key: t.type, label: t.label, count: t.count, color: "var(--color-accent)" }],
              to: exposure({ type: t.type }),
              hint: `Show exposed ${t.label.toLowerCase()}`,
            }))}
          />
        )}
      </DashCard>

      <DashCard
        title="Exposure trend"
        sub="From the daily snapshots"
        right={<LegendKeys items={[{ label: "Exposed assets", color: EXPOSED_COLOR }, { label: "Paths to crown jewels", color: JEWEL_COLOR }]} />}
        className="lg:col-span-6"
      >
        {known < 2 ? (
          <ChartEmpty height="h-48">
            The trend fills in from {d.history_since ? dayLabel(d.history_since) : "today"}: one snapshot a day.
            {known === 1 ? ` Today: ${k.exposed_assets.value} exposed assets.` : ""}
          </ChartEmpty>
        ) : (
          <div className="h-48">
            <ResponsiveContainer>
              <LineChart data={points} margin={{ top: 4, right: 8, bottom: 0, left: -4 }}>
                <CartesianGrid {...GRID} />
                <XAxis dataKey="label" {...AXIS} minTickGap={24} />
                <YAxis {...AXIS} allowDecimals={false} width={40} />
                <Tooltip cursor={{ stroke: "var(--color-ink-3)", strokeDasharray: "3 3" }} content={<ChartTip />} />
                <Line type="monotone" dataKey="exposed_assets" name="Exposed assets" stroke={EXPOSED_COLOR} strokeWidth={2} dot={{ r: 3, strokeWidth: 0, fill: EXPOSED_COLOR }} isAnimationActive={false} />
                <Line type="monotone" dataKey="crown_jewel_paths" name="Paths to crown jewels" stroke={JEWEL_COLOR} strokeWidth={2} strokeDasharray="5 4" dot={{ r: 3, strokeWidth: 0, fill: JEWEL_COLOR }} isAnimationActive={false} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        )}
      </DashCard>

      <DashCard
        title="Internet-exposed attack paths, highest risk first"
        sub={d.paths_total > d.paths.length ? `Top ${d.paths.length} of ${d.paths_total}` : undefined}
        right={<ViewLink to="/attack-paths" label="Open Attack paths" />}
        className="lg:col-span-12"
      >
        {d.paths.length === 0 ? (
          <ChartEmpty height="h-32">No attack paths start from the internet.</ChartEmpty>
        ) : (
          <div className="-mx-1 overflow-x-auto">
            <table className="w-full min-w-[640px] text-[13px]">
              <thead>
                <tr className="border-b border-line text-left text-[11px] uppercase tracking-[0.06em] text-ink-3">
                  <SortHeader sortKey="entry" label="Entry point" sort={sorted.sort} onSort={sorted.onSort} className="px-1 py-1.5 font-semibold" />
                  <SortHeader sortKey="path" label="Path" sort={sorted.sort} onSort={sorted.onSort} className="px-1 py-1.5 font-semibold" />
                  <SortHeader sortKey="target" label="Target" sort={sorted.sort} onSort={sorted.onSort} className="px-1 py-1.5 font-semibold" />
                  <SortHeader sortKey="severity" label="Severity" sort={sorted.sort} onSort={sorted.onSort} className="px-1 py-1.5 font-semibold" />
                  <SortHeader sortKey="steps" label="Steps" sort={sorted.sort} onSort={sorted.onSort} className="px-1 py-1.5 text-right font-semibold" />
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {sorted.rows.map((p) => (
                  <tr key={p.id}>
                    <td className="max-w-[16rem] px-1 py-2">
                      <Link to={href("/attack-paths", { path: p.id })} className="block truncate font-semibold text-ink hover:text-accent hover:underline" title={p.entry.detail ?? p.entry.name}>
                        {p.entry.name}
                      </Link>
                      {p.entry.detail && <span className="block truncate text-xs text-ink-3">{p.entry.detail.replace(/^Internet-exposed \((.*)\)$/, "$1")}</span>}
                    </td>
                    <td className="max-w-[24rem] truncate px-1 py-2 text-ink-3" title={p.weaknesses.join("\n")}>
                      Internet → {p.steps.map((s) => s.name).join(" → ")}
                    </td>
                    <td className="max-w-[12rem] truncate px-1 py-2 text-ink">{p.target.name}</td>
                    <td className="px-1 py-2">
                      <SeverityBadge severity={p.severity} />
                    </td>
                    <td className="px-1 py-2 text-right text-ink">{p.steps.length}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </DashCard>
    </div>
  );
}
