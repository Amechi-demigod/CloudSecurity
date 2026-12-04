import { ChevronRight, ShieldCheck } from "lucide-react";
import { statusLabel } from "../lib/labels";
import { Fragment, useState } from "react";
import { Link, Navigate, useSearchParams } from "react-router-dom";
import { api, type Finding } from "../api";
import { useAuth } from "../auth/context";
import AssetDrawer from "../components/AssetDrawer";
import { Button, Card, Empty, ErrorNote, FilterBar, FilterChips, FilterMulti, FilterSearch, FilterSelect, FromDashboardBanner, NameCell, PageHeader, Pill, PillRow, Table, TextCell, type FilterChip, type PillTone } from "../components/ui";
import { PROVIDER_LABEL, TYPE_LABEL, fmtAgo } from "../lib/format";
import { useApi } from "../lib/useApi";
import { useSortState } from "../lib/useSort";
import { useUrlMulti } from "../lib/urlState";
import { useUrlState } from "../lib/useUrlState";
import { PAGE_INFO } from "../lib/pageInfo";
import { multiChips } from "../lib/multiFilter";

const SEV_TONE: Record<string, PillTone> = { critical: "critical", high: "high", medium: "medium", low: "neutral" };

const STATUS_OPTIONS = [{ value: "open", label: "Open" }, { value: "resolved", label: "Fixed" }, { value: "suppressed", label: "Snoozed" }];
const STATUSES = STATUS_OPTIONS.map((o) => o.value);
const SEVERITY_OPTIONS = ["critical", "high", "medium", "low"].map((value) => ({ value, label: value }));

export default function Findings() {
  // Deep links: ?severity=, ?status=, ?provider=, ?compliance=, ?category=, ?subscription= (dashboards); ?rule= (compliance); ?finding=<id> redirects below
  const [params, setParams] = useSearchParams();
  const linked = params.get("finding");
  const [severity, setSeverity] = useUrlMulti("severity");
  const [statusSel, setStatus] = useUrlMulti("status");
  // No status chosen means the default, open issues; the old ?status=all means every status.
  const status = statusSel.length === 0 ? ["open"] : statusSel.includes("all") ? STATUSES : statusSel;
  const statusKey = status.join(",");
  const [source, setSource] = useUrlMulti("source");
  const [provider, setProvider] = useUrlMulti("provider");
  const [compliance, setCompliance] = useUrlState("compliance");
  // Set by dashboard links only (no control on this page): finding category and cloud account.
  const [category, setCategory] = useUrlState("category");
  const [subscription, setSubscription] = useUrlMulti("subscription");
  const { data: facets } = useApi(api.facets, []);
  const [rule, setRule] = useUrlState("rule");
  // Closed findings only: "removed" = closed because the cloud resource no longer exists.
  const [reason, setReason] = useUrlState("reason");
  const [expanded, setExpanded] = useState<string | null>(null);
  const [asset, setAsset] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const { can, platformAdmin } = useAuth();
  const canTriage = can("analyst");

  // The server sorts the whole result (the list is capped), so the sort goes to the API.
  const sorted = useSortState(["severity", "title", "resource", "status", "first_seen"], { key: "severity", dir: "desc" }, { severity: "desc", first_seen: "desc" });
  const { data, error, reload, loading } = useApi(
    () =>
      api.findings({
        severity: severity.join(",") || undefined,
        status: statusKey,
        source: source.join(",") || undefined,
        provider: provider.join(",") || undefined,
        compliance: compliance || undefined,
        category: category || undefined,
        subscription_id: subscription.join(",") || undefined,
        rule_id: rule || undefined,
        close_reason: reason === "removed" ? "resource_removed" : undefined,
        sort: sorted.sort.key,
        dir: sorted.sort.dir,
      }),
    [severity.join(","), statusKey, source.join(","), provider.join(","), compliance, category, subscription.join(","), rule, reason, sorted.sort.key, sorted.sort.dir],
  );
  const clearAll = () => setParams(new URLSearchParams(), { replace: true });
  const subName = (id: string) => facets?.subscriptions.find((x) => x.id === id)?.name ?? id;
  const sourceOptions = [...(platformAdmin ? [{ value: "simulated", label: "Demo data" }] : []), { value: "azure", label: "Azure" }, { value: "aws", label: "AWS" }, { value: "gcp", label: "Google Cloud" }];
  const providerOptions = ["azure", "aws", "gcp"].map((p) => ({ value: p, label: PROVIDER_LABEL[p] }));
  // Cloud only matters when more than one cloud is connected (or a link already filters on it).
  const showCloud = (facets?.providers.length ?? 0) > 1 || provider.length > 0;
  const isDefaultStatus = statusKey === "open";
  const chips: FilterChip[] = [
    ...multiChips({ label: "Severity", values: severity, options: SEVERITY_OPTIONS, labelOf: (v) => v, onChange: setSeverity }),
    ...(isDefaultStatus ? [] : multiChips({ label: "Status", values: status, options: STATUS_OPTIONS, labelOf: (v) => STATUS_OPTIONS.find((o) => o.value === v)?.label ?? v, onChange: setStatus })),
    ...(reason ? [{ label: "Reason", value: "Resource removed", onRemove: () => setReason("") }] : []),
    ...multiChips({ label: "Cloud", values: provider, options: providerOptions, labelOf: (v) => PROVIDER_LABEL[v] ?? v, onChange: setProvider }),
    ...multiChips({ label: "Source", values: source, options: sourceOptions, labelOf: (v) => sourceOptions.find((o) => o.value === v)?.label ?? v, onChange: setSource }),
    ...(compliance ? [{ label: "Framework", value: compliance, onRemove: () => setCompliance("") }] : []),
    ...(category ? [{ label: "Category", value: category, onRemove: () => setCategory("") }] : []),
    ...multiChips({ label: "Account", values: subscription, options: (facets?.subscriptions ?? []).map((x) => ({ value: x.id })), labelOf: subName, onChange: setSubscription }),
    ...(rule ? [{ label: "Rule", value: rule, onRemove: () => setRule("") }] : []),
  ];
  const filtered = chips.some((c) => c.label !== "Status");

  async function setFindingStatus(f: Finding, s: Finding["status"]) {
    try {
      await api.updateFinding(f.id, s);
      setActionError(null);
      reload();
    } catch (e) {
      setActionError(e instanceof Error ? e.message : String(e));
    }
  }

  // Old deep links (notifications): /findings?finding=<id> now opens the finding's own page.
  if (linked) return <Navigate to={`/findings/${encodeURIComponent(linked)}`} replace />;

  return (
    <div>
      <PageHeader
        title="Cloud issues"
        info={PAGE_INFO.cloudIssues}
        actions={
          <Link to="/attack-paths" className="rounded border border-line bg-surface-2 px-3 py-1.5 text-sm font-medium text-ink hover:bg-line">
            Attack paths
          </Link>
        }
        subtitle="Settings in your cloud accounts that put you at risk."
      />
      <ErrorNote error={actionError} />
      <Card>
        <FromDashboardBanner count={data?.length} noun="issues" />
        <FilterBar
          count={data ? `${data.length} ${data.length === 1 ? "issue" : "issues"}` : undefined}
          moreActive={[reason, showCloud ? provider.length : 0, source.length].filter(Boolean).length}
          more={
            <>
              <FilterSelect
                label="Reason"
                value={reason}
                onChange={(v) => {
                  setReason(v);
                  if (v && isDefaultStatus) setStatus(["resolved"]);
                }}
                options={[{ value: "", label: "Any" }, { value: "removed", label: "Resource removed" }]}
              />
              {showCloud && <FilterMulti label="Cloud" values={provider} onChange={setProvider} options={providerOptions} />}
              <FilterMulti label="Source" values={source} onChange={setSource} options={sourceOptions} />
            </>
          }
        >
          <FilterMulti label="Status" values={status} onChange={setStatus} options={STATUS_OPTIONS} />
          <FilterMulti label="Severity" values={severity} onChange={setSeverity} options={SEVERITY_OPTIONS} />
          <FilterSearch value={compliance} onChange={setCompliance} placeholder="Framework, e.g. CIS AWS 2.1" label="Filter by compliance framework" />
        </FilterBar>
        <FilterChips chips={chips} onClearAll={clearAll} />
          <Table
            tableId="findings"
            head={[
              { label: "Severity", sort: "severity", w: 110 },
              { label: "Issue", sort: "title", w: 360 },
              { label: "Resource", sort: "resource", w: 260 },
              { label: "Compliance", w: 170 },
              { label: "Status", sort: "status", w: 120 },
              { label: "First seen", sort: "first_seen", w: 110 },
              { label: "Details", srOnly: true },
            ]}
            sort={sorted.sort}
            onSort={sorted.onSort}
            loading={loading}
            rowCount={data?.length ?? 0}
            noun="issues"
            pageSize={50}
            filtered={filtered}
            onClearFilters={clearAll}
            error={data ? null : error}
            onRetry={reload}
            empty={
              <Empty icon={ShieldCheck} title={!filtered && isDefaultStatus ? "No open findings" : "No findings match these filters"}>
                {isDefaultStatus ? "Nothing to fix here right now. Run a scan under Settings > Connections to re-check." : "Try another status or clear a filter."}
              </Empty>
            }
          >
            {data?.map((f) => (
              <Fragment key={f.id}>
                <tr className="cursor-pointer hover:bg-surface-2" onClick={() => setExpanded(expanded === f.id ? null : f.id)}>
                  <td className="px-3 py-2">
                    <Pill tone={SEV_TONE[f.severity] ?? "neutral"}>{f.severity[0].toUpperCase() + f.severity.slice(1)}</Pill>
                  </td>
                  <td className="px-3 py-2">
                    <div className="min-w-0" onClick={(e) => e.stopPropagation()}>
                      <Link to={`/findings/${f.id}`} title={f.title} className="block overflow-hidden text-ellipsis whitespace-nowrap font-semibold text-ink hover:text-accent hover:underline">
                        {f.title}
                      </Link>
                      <span className="block truncate font-mono text-xs text-ink-3">{f.rule_id}</span>
                    </div>
                  </td>
                  <td className="px-3 py-2">
                    <NameCell name={f.asset_name ?? ""} sub={TYPE_LABEL[f.asset_type ?? ""] ?? f.asset_type} onOpen={() => setAsset(f.asset_id)} />
                  </td>
                  <td className="px-3 py-2">
                    <PillRow>
                      {f.compliance.slice(0, 2).map((c) => (
                        <Pill key={c} title={c}>{c.length > 14 ? `${c.slice(0, 13)}…` : c}</Pill>
                      ))}
                      {f.compliance.length > 2 && <Pill title={f.compliance.slice(2).join(", ")}>+{f.compliance.length - 2}</Pill>}
                    </PillRow>
                  </td>
                  <td className="px-3 py-2">
                    <PillRow>
                      {f.status === "resolved" && f.close_reason === "resource_removed" ? (
                        <Pill title="Closed because the cloud resource no longer exists">Removed</Pill>
                      ) : (
                        <Pill tone={f.status === "open" ? "high" : f.status === "resolved" ? "good" : "neutral"}>{statusLabel(f.status)}</Pill>
                      )}
                    </PillRow>
                  </td>
                  <td className="px-3 py-2">
                    <TextCell muted>{fmtAgo(f.first_seen)}</TextCell>
                  </td>
                  <td className="px-3 py-2 text-right text-xs text-ink-3">{expanded === f.id ? "▲" : "▼"}</td>
                </tr>
                {expanded === f.id && (
                  <tr className="bg-surface-0/40">
                    <td colSpan={7} className="px-4 py-3 text-sm">
                      <p className="text-ink-2">{f.description}</p>
                      <p className="mt-2">
                        <span className="text-ink-3">Remediation: </span>
                        {f.remediation}
                      </p>
                      <p className="mt-2 font-mono text-xs text-ink-3">Evidence: {JSON.stringify(f.evidence)}</p>
                      <Link to={`/findings/${f.id}`} className="mt-2 inline-flex items-center gap-0.5 text-xs font-medium text-accent hover:underline">
                        Open full details, affected resources and history
                        <ChevronRight aria-hidden className="h-3.5 w-3.5" />
                      </Link>
                      {canTriage ? (
                      <div className="mt-3 flex gap-2">
                        {f.status !== "suppressed" && <Button onClick={() => setFindingStatus(f, "suppressed")}>Snooze</Button>}
                        {f.status !== "resolved" && <Button onClick={() => setFindingStatus(f, "resolved")}>Mark as fixed</Button>}
                        {f.status !== "open" && <Button onClick={() => setFindingStatus(f, "open")}>Reopen</Button>}
                      </div>
                      ) : (
                        <p className="mt-3 text-xs text-ink-3">Read-only access: an analyst or admin can suppress or resolve findings.</p>
                      )}
                    </td>
                  </tr>
                )}
              </Fragment>
            ))}
          </Table>
      </Card>
      <AssetDrawer assetId={asset} onClose={() => setAsset(null)} onNavigate={setAsset} />
    </div>
  );
}
