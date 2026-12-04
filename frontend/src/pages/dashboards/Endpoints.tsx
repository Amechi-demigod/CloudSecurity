import { Laptop } from "lucide-react";
import { Link } from "react-router-dom";
import { api } from "../../api";
import { directoryApi, type DirectorySummary } from "../../directoryApi";
import { BarRows, ChartEmpty, Composition, DashCard, KpiTile, ViewLink } from "../../components/dash";
import { Empty, ErrorNote } from "../../components/ui";
import { CAT_COLORS, href, OTHER_COLOR, sevSegments } from "../../lib/dash";
import { SEV_COLOR } from "../../lib/format";
import { useApi } from "../../lib/useApi";
import type { TabProps } from "../Dashboard";
import { TabSkeleton } from "./Skeleton";

const OS_LABEL: Record<string, string> = { windows: "Windows", macos: "macOS", linux: "Linux" };

/** Directory machines that have an agent (directory discovery): each physical machine once, whether it is
 * in Active Directory, Entra ID, Intune or several of them. */
function CoverageTile({ cov, unmanaged, days }: { cov: DirectorySummary["coverage"]; unmanaged: number; days: number }) {
  const without = Math.max(0, cov.directory_computers - cov.managed);
  // "No agent" matches the Discovery page (computers in use); the rest are stale.
  const noAgent = Math.min(unmanaged, without);
  return (
    <KpiTile
      label="Agent coverage"
      value={cov.pct != null ? cov.pct : "—"}
      unit={cov.pct != null ? "%" : undefined}
      to="/it-assets/discovery?type=not_managed"
      hint="Machines from your directories (each counted once across AD, Entra ID and Intune) matched to an active agent device; open the machines without an agent"
      days={days}
      segments={[
        { key: "managed", label: "With agent", count: cov.managed, color: "var(--color-good)" },
        { key: "unmanaged", label: "No agent", count: noAgent, color: SEV_COLOR.high, to: "/it-assets/discovery?type=not_managed" },
        { key: "inactive", label: "Stale", count: without - noAgent, color: "var(--color-ink-3)", to: "/it-assets/discovery?type=stale_computer" },
      ].filter((s) => s.count > 0)}
      footer={`${cov.managed.toLocaleString()} of ${cov.directory_computers.toLocaleString()} directory machines have an agent`}
    />
  );
}

const CLASS_ROWS = [
  { key: "workstation", label: "Workstations" },
  { key: "server", label: "Servers" },
  { key: "domain_controller", label: "Domain controllers" },
];

/** Agent coverage per device class: directory machines with / without an agent when a
 * directory is connected, else the managed devices per class. */
function ClassCoverage({ byClass, dirByClass }: { byClass: Record<string, number>; dirByClass?: DirectorySummary["coverage"]["by_class"] }) {
  const rows = CLASS_ROWS.map((c) => {
    const dirc = dirByClass?.[c.key];
    const agents = byClass[c.key] ?? 0;
    if (dirc && dirc.directory_computers > 0) {
      const without = Math.max(0, dirc.directory_computers - dirc.managed);
      return {
        key: c.key,
        label: c.label,
        total: dirc.directory_computers,
        valueLabel: `${dirc.managed} of ${dirc.directory_computers}`,
        segments: [
          { key: "with", label: `${dirc.managed} with agent`, count: dirc.managed, color: "var(--color-good)" },
          { key: "without", label: `${without} without agent`, count: without, color: SEV_COLOR.high },
        ],
        to: href("/it-assets/discovery", { view: "computers", status: "all", class: c.key }),
        hint: `${c.label} in your directories: ${dirc.pct ?? 0}% have an agent (${agents} enrolled devices)`,
      };
    }
    return {
      key: c.key,
      label: c.label,
      total: agents,
      valueLabel: `${agents}`,
      segments: [{ key: "agents", label: `${agents} enrolled`, count: agents, color: CAT_COLORS[0] }],
      to: href("/devices", { class: c.key }),
      hint: `Enrolled ${c.label.toLowerCase()}`,
    };
  });
  return <BarRows labelWidth="9rem" rows={rows} />;
}

export default function EndpointsTab({ range }: TabProps) {
  // Devices are not tied to a cloud account, so the account filter does not apply here.
  const { data: d, error } = useApi(() => api.dashEndpoints({ range }), [range], 60000);
  // Directory discovery: shown only when a directory source exists (errors just hide the tile).
  const { data: dir } = useApi(() => directoryApi.summary().catch(() => null), [], 120000);
  if (!d) return error ? <ErrorNote error={error} /> : <TabSkeleton />;
  const k = d.kpis;
  const days = d.days;
  if (d.managed === 0) {
    return (
      <DashCard title="Endpoints">
        <Empty icon={Laptop} title="No endpoints enrolled yet" action={<Link className="text-sm font-medium text-accent hover:underline" to="/devices">Enroll Windows, macOS and Linux devices</Link>}>
          Enrolled devices report their posture, software and vulnerabilities here.
        </Empty>
      </DashCard>
    );
  }
  const osParts = Object.entries(d.by_os)
    .sort((a, b) => b[1] - a[1])
    .map(([os, n], i) => ({ key: os, label: OS_LABEL[os] ?? os, count: n, color: CAT_COLORS[Math.min(i, 2)], to: href("/devices", { os }) }));
  const issueMax = Math.max(1, ...d.issues.map((i) => i.devices));
  const vMax = Math.max(1, ...Object.values(d.vulnerabilities.by_severity));
  const verMax = Math.max(1, ...d.agent_versions.map((v) => v.devices));
  const conn = d.connectivity;
  const osu = d.os_updates;

  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
      <div className={`grid grid-cols-1 gap-4 sm:grid-cols-2 lg:col-span-12 ${["xl:grid-cols-4", "xl:grid-cols-5", "xl:grid-cols-6"][(dir && dir.sources > 0 ? 1 : 0) + (osu && osu.reporting > 0 ? 1 : 0)]}`}>
        {dir && dir.sources > 0 && <CoverageTile cov={dir.coverage} unmanaged={dir.counts.not_managed ?? 0} days={days} />}
        <KpiTile label="Managed devices" value={k.managed.value} to="/devices" delta={k.managed.delta} better="up" days={days} segments={osParts} />
        <KpiTile
          label="Failing posture checks"
          value={k.failing.value}
          to={href("/devices", { health: "critical,warning" })}
          hint="Devices with at least one failing posture check"
          delta={k.failing.delta}
          days={days}
          segments={[
            { key: "critical", label: "At risk", count: d.by_health.critical, color: SEV_COLOR.critical, to: href("/devices", { health: "critical" }) },
            { key: "warning", label: "Warning", count: d.by_health.warning, color: SEV_COLOR.medium, to: href("/devices", { health: "warning" }) },
            { key: "healthy", label: "Healthy", count: d.by_health.healthy, color: "var(--color-good)", to: href("/devices", { health: "healthy" }) },
          ].filter((s) => s.count > 0)}
        />
        <KpiTile label="Sign-in suspended" value={k.suspended.value} to="/devices" hint="Devices with sign-in suspended (host isolation)" delta={k.suspended.delta} days={days}
          footer={`${d.managed - k.suspended.value!} devices allow sign-in`} />
        {osu && osu.reporting > 0 && (
          <KpiTile
            label="Missing security updates"
            value={osu.devices_missing_security}
            to={href("/devices", { updates: "security" })}
            hint="Windows devices missing security or critical OS updates (Windows Update report); open them"
            days={days}
            segments={[
              { key: "critical", label: "Critical (MSRC)", count: osu.devices_missing_critical, color: SEV_COLOR.critical, to: href("/devices", { issue: "os_critical_updates_missing" }) },
              { key: "security", label: "Other security", count: osu.devices_missing_security - osu.devices_missing_critical, color: SEV_COLOR.high, to: href("/devices", { updates: "security" }) },
              { key: "ok", label: "No security update missing", count: osu.reporting - osu.devices_missing_security, color: "var(--color-good)", to: href("/devices", { updates: "none" }) },
            ].filter((s) => s.count > 0)}
            footer={osu.oldest_security_days !== null
              ? `Oldest missing security update: ${osu.oldest_security_days} days · ${osu.reporting} devices reporting`
              : `${osu.reporting} devices reporting`}
          />
        )}
        <KpiTile
          label="Outdated agent"
          value={k.outdated.value}
          to="/devices/updates"
          hint={d.latest_agent_version ? `Older than ${d.latest_agent_version}` : undefined}
          delta={k.outdated.delta}
          days={days}
          segments={[
            { key: "current", label: d.latest_agent_version ? `On ${d.latest_agent_version}+` : "Current", count: d.managed - d.outdated, color: CAT_COLORS[0] },
            { key: "outdated", label: "Outdated", count: d.outdated, color: OTHER_COLOR },
          ].filter((s) => s.count > 0)}
        />
      </div>

      {d.by_class && (
        <DashCard
          title="Coverage by device class"
          sub={dir && dir.sources > 0 ? "Directory machines with an agent: workstations, servers and domain controllers" : "Enrolled devices per class"}
          right={<ViewLink to="/devices" />}
          className="lg:col-span-12"
        >
          <ClassCoverage byClass={d.by_class} dirByClass={dir && dir.sources > 0 ? dir.coverage.by_class : undefined} />
        </DashCard>
      )}

      <DashCard title="Failing posture checks" sub="Devices per issue" right={<ViewLink to="/devices" />} className="lg:col-span-6 xl:col-span-5">
        {d.issues.length === 0 ? (
          <ChartEmpty height="h-40">Every device passes its posture checks.</ChartEmpty>
        ) : (
          <BarRows
            max={issueMax}
            labelWidth="12rem"
            rows={d.issues.slice(0, 8).map((i) => ({
              key: i.code,
              label: i.title,
              total: i.devices,
              segments: [{ key: i.code, label: `${i.severity} · ${i.devices} devices`, count: i.devices, color: SEV_COLOR[i.severity] }],
              to: href("/devices", { issue: i.code }),
              hint: `Show devices: ${i.title}`,
            }))}
          />
        )}
      </DashCard>

      <DashCard title="Vulnerabilities on devices" sub={`${d.vulnerabilities.total} open · ${d.vulnerabilities.kev} known exploited`} right={<ViewLink to={href("/vulnerabilities", { scope: "device" })} />} className="lg:col-span-6 xl:col-span-4">
        {d.vulnerabilities.total === 0 ? (
          <ChartEmpty height="h-40">No vulnerabilities found on devices.</ChartEmpty>
        ) : (
          <BarRows
            max={vMax}
            labelWidth="5rem"
            rows={sevSegments(d.vulnerabilities.by_severity).map((s) => ({
              key: s.key,
              label: s.label,
              total: s.count,
              segments: [s],
              to: href("/vulnerabilities", { scope: "device", severity: s.key }),
            }))}
          />
        )}
      </DashCard>

      <DashCard title="Check-in" className="lg:col-span-6 xl:col-span-3">
        <Composition
          segments={[
            { key: "active", label: "Active", count: conn.active, color: "var(--color-good)", to: href("/devices", { connectivity: "active" }) },
            { key: "stale", label: "No check-in 24 h", count: conn.stale, color: SEV_COLOR.medium, to: href("/devices", { connectivity: "stale" }) },
            { key: "inactive", label: "Inactive 7 d", count: conn.inactive, color: SEV_COLOR.high, to: href("/devices", { connectivity: "inactive" }) },
            { key: "never", label: "Never", count: conn.never, color: OTHER_COLOR },
          ].filter((s) => s.count > 0)}
        />
        <h3 className="mt-5 text-xs font-semibold uppercase tracking-[0.06em] text-ink-3">Agent versions</h3>
        <div className="mt-1">
          <BarRows
            max={verMax}
            labelWidth="5rem"
            rows={d.agent_versions.slice(0, 5).map((v, i) => ({
              key: v.version,
              label: v.version,
              total: v.devices,
              segments: [{ key: v.version, label: `${v.devices} devices`, count: v.devices, color: i === 0 ? CAT_COLORS[0] : OTHER_COLOR }],
              to: "/devices/updates",
            }))}
          />
        </div>
      </DashCard>
    </div>
  );
}
