import { Check, Circle, Globe2, Play, Plus } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useAuth } from "../../auth/context";
import { AddTargetsPanel, type FlowStart } from "../../components/addTargets";
import { NotAsvBanner, ResultBadge, ScopeModal } from "../../components/external";
import { OverflowMenu } from "../../components/OverflowMenu";
import ReputationPanel from "./Reputation";
import { FindingsPanel } from "./ExternalFindings";
import { errMsg, inputCls } from "../../lib/externalUi";
import { checkingLine, needsProof } from "../../lib/addTargets";
import { ScanHistory, ScanSettingsDialog } from "../../components/externalScan";
import { fmtWindow, SCAN_ZONE } from "../../lib/scanWindow";
import { Button, Card, Empty, ErrorNote, Modal, NameCell, None, NumCell, PageHeader, Pill, PillRow, Table, TextCell, type PillTone } from "../../components/ui";
import { fmtDay } from "../../lib/dates";
import { externalApi, type ExtFindingGroup, type ExtOverview, type ExtTarget } from "../../externalApi";
import { fmtAgo, fmtHours, fmtTime } from "../../lib/format";
import { useUrlState } from "../../lib/useUrlState";
import { useApi } from "../../lib/useApi";
import { useSort } from "../../lib/useSort";
import { PAGE_INFO } from "../../lib/pageInfo";

function targetStatus(t: ExtTarget, now: number): { tone: PillTone; title: string; sub: string } {
  if (t.kind === "domain") {
    if (t.verified) {
      const by = t.verified_method === "dns" ? "by DNS record" : t.verified_method === "http" ? "by file" : (t.verified_detail ?? "covered by a verified domain");
      return { tone: "good", title: "Verified", sub: `${by}${t.verified_at ? `, ${fmtDay(t.verified_at)}` : ""}` };
    }
    if (t.check_state === "stopped") return { tone: "medium", title: "Stopped checking after 2 days", sub: "No record found · check again or remove it" };
    return { tone: "info", title: "Checking for your DNS record", sub: checkingLine(t, now) };
  }
  if (t.verified) {
    const by = t.verified_method === "cloud" ? "one of your cloud IPs" : t.verified_method === "domain" ? "points to a verified domain" : "by a Sentrigis administrator";
    return { tone: "good", title: "Approved", sub: `${by}${t.verified_at ? `, ${fmtDay(t.verified_at)}` : ""}` };
  }
  if (t.approval_status === "requested") return { tone: "info", title: "Waiting for approval", sub: t.attested_at ? `Asked ${fmtTime(t.attested_at)}` : "Asked" };
  if (t.approval_status === "rejected") return { tone: "critical", title: "Not approved", sub: t.approval_note ?? "Ask again with more detail" };
  return { tone: "medium", title: "Needs approval", sub: "Say why you may scan it" };
}

function scheduleText(t: ExtTarget, sched: ExtOverview["schedule"] | undefined): string {
  if (t.kind === "domain" && !t.verified) return t.check_state === "stopped" ? "Paused" : "Starts when verified";
  if (!t.verified) return t.approval_status === "requested" ? "Starts when approved" : "Not scheduled";
  if (!sched?.enabled) return "Off";
  return sched.interval_hours === 24 ? "Every day" : sched.interval_hours === 168 ? "Every week" : `Every ${fmtHours(sched.interval_hours)}`;
}

function TargetRow({ t, lastSeen, schedule, now, admin, analyst, anyRunning, scanning, onChange, onFlow }: {
  t: ExtTarget; lastSeen: string | null; schedule: ExtOverview["schedule"] | undefined; now: number; admin: boolean; analyst: boolean; anyRunning: boolean;
  scanning: boolean; onChange: () => void; onFlow: (s: FlowStart) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [removing, setRemoving] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const st = targetStatus(t, now);

  async function run(fn: () => Promise<unknown>) {
    setBusy(true);
    setMsg(null);
    try {
      await fn();
      onChange();
    } catch (e) {
      setMsg(errMsg(e));
    } finally {
      setBusy(false);
    }
  }

  const stopped = t.kind === "domain" && !t.verified && t.check_state === "stopped";
  const checking = t.kind === "domain" && !t.verified && !stopped;
  const needsAsk = t.kind !== "domain" && !t.verified && t.approval_status !== "requested";
  let primary: React.ReactNode = null;
  if (admin) {
    if (checking) primary = <Button variant="primary" onClick={() => onFlow({ step: 2, targetId: t.id })}>Show record</Button>;
    else if (stopped) primary = <Button variant="primary" disabled={busy} onClick={() => void run(() => externalApi.checkAgain(t.id))}>Check again</Button>;
    else if (needsAsk) primary = <Button variant="primary" onClick={() => onFlow({ step: 3, targetId: t.id })}>{t.approval_status === "rejected" ? "Ask again" : "Request approval"}</Button>;
    else primary = <Button onClick={() => setSettingsOpen(true)}>Settings</Button>;
  }

  return (
    <li className="border-b border-line px-4 py-3 last:border-0">
      <div className="flex items-center gap-3">
        <div className="w-[260px] min-w-0 shrink-0">
          <NameCell name={t.value} sub={t.kind === "cidr" ? "IP range" : t.kind === "ip" ? "IP address" : "Domain · subdomains included"} />
        </div>
        <div className="min-w-0 flex-1">
          <PillRow>
            <Pill tone={st.tone}>{st.title}</Pill>
            {t.default_password_checks && <Pill tone="medium" title="Default-password checks are on">Passwords</Pill>}
          </PillRow>
          <p className="mt-0.5 text-xs text-ink-3">{st.sub}</p>
        </div>
        <div className="w-[140px] shrink-0 text-sm text-ink-2" title={t.window_start_hour == null ? undefined : `Scans run ${fmtWindow(t.window_start_hour, t.window_end_hour)} ${SCAN_ZONE.label} time`}>{scheduleText(t, schedule)}</div>
        <div className="w-[110px] shrink-0 text-sm text-ink-2">{scanning ? "Running…" : lastSeen ? fmtAgo(lastSeen) : "Not yet"}</div>
        <div className="flex shrink-0 items-center gap-2">
          {primary}
          <OverflowMenu
            label={`More actions for ${t.value}`}
            items={[
              ...(analyst && t.verified ? [{ label: scanning ? "Scanning…" : `Scan only ${t.value}`, disabled: busy || anyRunning, onSelect: () => void run(async () => { await externalApi.scanTarget(t.id); }) }] : []),
              ...(admin && primary !== null && (checking || stopped || needsAsk) ? [{ label: "Settings", onSelect: () => setSettingsOpen(true) }] : []),
              ...(admin ? [{ label: "Remove…", danger: true, disabled: busy, onSelect: () => setRemoving(true) }] : []),
            ]}
          />
        </div>
      </div>
      {msg && <p role="status" className="mt-2 text-sm text-ink-2">{msg}</p>}
      {settingsOpen && <ScanSettingsDialog t={t} onClose={() => setSettingsOpen(false)} onSaved={onChange} />}
      <Modal open={removing} onClose={() => setRemoving(false)} title={`Remove ${t.value}?`}>
        <p className="text-sm text-ink-2">It will no longer be scanned. Issues already found for it stay in your history.</p>
        <div className="mt-4 flex justify-end gap-2">
          <Button onClick={() => setRemoving(false)}>Cancel</Button>
          <Button variant="danger" onClick={() => { setRemoving(false); void run(() => externalApi.removeTarget(t.id)); }}>Remove</Button>
        </div>
      </Modal>
    </li>
  );
}

const TABS = [
  { key: "overview", label: "Overview" },
  { key: "results", label: "Scan results" },
  { key: "history", label: "Scan history" },
  { key: "systems", label: "Systems found" },
  { key: "targets", label: "Domains & IPs" },
  { key: "reputation", label: "Reputation" },
] as const;
type TabKey = (typeof TABS)[number]["key"];

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;

/** One plain sentence about what dominates the failing findings (only counts the API returned). */
function failSentence(groups: ExtFindingGroup[]): string {
  const top = [...groups].sort((a, b) => b.affected - a.affected).slice(0, 3);
  if (top.length === 0) return "";
  const parts = top.map((g) => `${g.title} (${plural(g.affected, "place")})`);
  const list = parts.length > 1 ? `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}` : parts[0];
  return `The biggest sources are ${list}.`;
}

function ScheduleModal({ open, onClose, o, onSaved }: { open: boolean; onClose: () => void; o: ExtOverview | null | undefined; onSaved: () => void }) {
  const [hours, setHours] = useState(String(o?.schedule.interval_hours ?? 168));
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  async function save() {
    setBusy(true);
    setErr(null);
    try {
      await externalApi.setSchedule(true, Number(hours));
      onSaved();
      onClose();
    } catch (e) {
      setErr(errMsg(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <Modal open={open} onClose={onClose} title="Scan automatically">
      <div className="space-y-3">
        <label className="block text-sm text-ink-2">
          Scan every
          <select aria-label="Scan interval" className={`${inputCls} mt-1`} value={hours} onChange={(e) => setHours(e.target.value)}>
            <option value="24">day</option><option value="168">week</option><option value="336">2 weeks</option><option value="720">30 days</option>
          </select>
        </label>
        <ErrorNote error={err} />
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" disabled={busy} onClick={() => void save()}>Save</Button>
        </div>
      </div>
    </Modal>
  );
}

function ChecklistItem({ done, title, sub, action }: { done: boolean; title: string; sub: string; action?: { label: string; onClick: () => void } }) {
  return (
    <li className="flex items-start gap-3 py-2.5">
      {done ? <Check aria-hidden className="mt-0.5 h-4 w-4 shrink-0 text-good" /> : <Circle aria-hidden className="mt-0.5 h-4 w-4 shrink-0 text-ink-3" />}
      <div className="min-w-0 flex-1">
        <div className={`text-sm font-medium ${done ? "text-ink-2" : "text-ink"}`}>{title}<span className="sr-only">{done ? " (done)" : " (to do)"}</span></div>
        <div className="text-xs text-ink-3">{sub}</div>
      </div>
      {!done && action && <Button onClick={action.onClick}>{action.label}</Button>}
    </li>
  );
}

export default function AttackSurface() {
  const { can } = useAuth();
  const admin = can("admin");
  const [tabParam] = useUrlState("tab", "overview");
  const tab: TabKey = TABS.some((t) => t.key === tabParam) ? (tabParam as TabKey) : "overview";
  const [, setParams] = useSearchParams();
  /** Switching tabs drops the filters of the previous one. */
  const setTab = (k: TabKey) => setParams(k === "overview" ? {} : { tab: k }, { replace: true });
  const ov = useApi(externalApi.overview, [], 8000);
  const targets = useApi(externalApi.targets, [], 10000);
  const hosts = useApi(externalApi.hosts, [], 20000);
  const scans = useApi(externalApi.scans, [], 20000);
  const reports = useApi(externalApi.reports, []);
  const o = ov.data;
  const failing = o?.result === "fail";
  const failGroups = useApi(() => (failing ? externalApi.findingsGrouped({ status: "open", pre_asv: "fail" }) : Promise.resolve([])), [failing, o?.failing_findings]);
  const sortedHosts = useSort(
    hosts.data,
    {
      host: (h) => h.host,
      ports: (h) => h.ports.length,
      findings: (h) => h.findings,
      first: (h) => h.first_seen,
    },
    { key: "host", dir: "asc" },
    { ports: "desc", findings: "desc", first: "desc" },
  );
  const [err, setErr] = useState<string | null>(null);
  const [flow, setFlow] = useState<FlowStart | null>(null);
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, []);
  const [scheduling, setScheduling] = useState(false);
  const [scoping, setScoping] = useState(false);
  // a running scan of a single target names it (its record lists only that target)
  const runningScan = scans.data?.find((x) => x.status === "running");
  const runningTarget = o?.running && runningScan?.trigger === "target" ? (runningScan.targets[0] ?? null) : null;

  function reloadAll() {
    ov.reload();
    targets.reload();
    scans.reload();
    hosts.reload();
    reports.reload();
  }
  async function act(fn: () => Promise<unknown>) {
    setErr(null);
    try {
      await fn();
      reloadAll();
    } catch (e) {
      setErr(errMsg(e));
    }
  }
  /** Scan results tab showing only what would fail a PCI scan. */
  function seeWhatToFix() {
    setParams((prev) => {
      const next = new URLSearchParams(prev);
      next.set("tab", "results");
      next.set("pre_asv", "fail");
      return next;
    }, { replace: true });
  }

  const list = targets.data ?? [];
  // The newest sighting of any system of the target: when it was last scanned.
  const lastSeenFor = (t: ExtTarget): string | null => {
    const mine = (hosts.data ?? []).filter((h) => (t.kind === "domain" ? h.host === t.value || h.host.endsWith(`.${t.value}`) : t.kind === "ip" ? h.ip === t.value || h.host === t.value : false));
    return mine.length ? mine.map((h) => h.last_seen).sort().slice(-1)[0] : null;
  };
  const domains = list.filter((t) => t.kind === "domain");
  const unproven = list.filter((t) => !t.verified);
  const hasTargets = list.length > 0;
  const proven = hasTargets && unproven.length === 0;
  const scheduleOn = o?.schedule.enabled ?? false;
  const scoped = !!o?.scope.confirmed_at;
  const doneCount = [hasTargets, proven, scheduleOn, scoped].filter(Boolean).length;
  const latestReport = reports.data?.[0];

  const answerBadge = <ResultBadge result={o?.result ?? null} />;
  const headline = !o || o.result === null
    ? "Run your first scan to see where you stand"
    : o.result === "fail"
      ? `${plural(o.failing_findings, "issue")} would fail your next PCI scan`
      : "Nothing would fail your next PCI scan";
  const sentence = !o || o.result === null
    ? hasTargets ? "Only verified domains and IP addresses are scanned." : "Add a domain you own, prove it's yours, then scan it."
    : o.result === "fail" ? failSentence(failGroups.data ?? []) : "Your internet-facing systems look fine to the last scan.";

  return (
    <div className="space-y-4">
      <PageHeader
        title="Attack surface"
        info={{ title: PAGE_INFO.attackSurface.title, text: `${PAGE_INFO.attackSurface.text} The scan runs from outside and never exploits anything. It is a readiness check for a PCI ASV scan: only an Approved Scanning Vendor can issue an official ASV scan report or an Attestation of Scan Compliance.` }}
        subtitle="What attackers can see of your systems from the internet."
        actions={
          <>
            <span className="text-sm text-ink-3">{o?.last_scan ? `Last scan ${fmtAgo(o.last_scan.started_at)}` : o ? "No scan yet" : ""}</span>
            <Link to="/attack-surface/reports" className="rounded border border-line bg-surface-2 px-3 py-1.5 text-sm font-medium text-ink hover:bg-line">Reports</Link>
            {can("analyst") && (
              <Button variant="primary" disabled={o?.running} title={o?.running ? "A scan is already running" : "Scan every verified domain and IP address"} onClick={() => void act(externalApi.scanNow)}>
                <Play aria-hidden className="mr-1 inline h-3.5 w-3.5" />
                {o?.running ? "Scan running…" : "Scan now"}
              </Button>
            )}
          </>
        }
      />
      <div role="tablist" aria-label="Attack surface" className="flex flex-wrap gap-1 border-b border-line">
        {TABS.map((t) => (
          <button
            key={t.key}
            type="button"
            role="tab"
            aria-selected={tab === t.key}
            onClick={() => setTab(t.key)}
            className={`-mb-px border-b-2 px-3 py-2 text-sm focus:outline-none focus-visible:ring-2 focus-visible:ring-accent ${tab === t.key ? "border-accent font-semibold text-ink" : "border-transparent text-ink-2 hover:text-ink"}`}
          >
            {t.label}
          </button>
        ))}
      </div>
      {tab !== "overview" && tab !== "reputation" && <NotAsvBanner />}
      <ErrorNote error={err ?? ov.error ?? targets.error} />

      {tab === "overview" && (
        <div className="grid gap-4 lg:grid-cols-12">
          <section className="space-y-3 rounded-xl border border-line bg-surface-1 p-5 lg:col-span-7">
            <div>{answerBadge}</div>
            <h2 className="text-xl font-semibold tracking-tight text-ink">{headline}</h2>
            {sentence && <p className="text-sm text-ink-2">{sentence}</p>}
            <div className="flex flex-wrap gap-2 pt-1">
              {failing && <Button variant="primary" onClick={seeWhatToFix}>See what to fix</Button>}
              {latestReport ? (
                <a className="rounded border border-line bg-surface-2 px-3 py-1.5 text-sm font-medium text-ink hover:bg-line" href={externalApi.reportPdfUrl(latestReport.id)}>Download report</a>
              ) : (
                <Link className="rounded border border-line bg-surface-2 px-3 py-1.5 text-sm font-medium text-ink hover:bg-line" to="/attack-surface/reports">Download report</Link>
              )}
            </div>
            <NotAsvBanner />
          </section>
          <section className="rounded-xl border border-line bg-surface-1 p-5 lg:col-span-5">
            <div className="flex items-baseline justify-between">
              <h2 className="text-sm font-semibold text-ink">Finish setting up</h2>
              <span className="text-xs text-ink-3">{doneCount} of 4 done</span>
            </div>
            <ul className="mt-2 divide-y divide-line">
              <ChecklistItem done={hasTargets} title="Add your domains" sub={hasTargets ? list.slice(0, 3).map((t) => t.value).join(", ") + (list.length > 3 ? ` and ${list.length - 3} more` : "") : "Add a domain or IP address you own"}
                action={admin ? { label: "Add", onClick: () => setFlow({ step: 1 }) } : undefined} />
              <ChecklistItem done={proven} title="Prove you own them" sub={proven ? "Verified" : hasTargets ? `${unproven.length} of ${list.length} waiting for proof` : "Add a domain first"}
                action={hasTargets && admin ? { label: "Verify", onClick: () => (list.some(needsProof) ? setFlow({ step: 2 }) : setTab("targets")) } : hasTargets ? { label: "Verify", onClick: () => setTab("targets") } : undefined} />
              <ChecklistItem done={scheduleOn} title="Scan automatically every week" sub={scheduleOn ? `Every ${o?.schedule.interval_hours === 24 ? "day" : o?.schedule.interval_hours === 168 ? "week" : `${o?.schedule.interval_hours} hours`}` : "Find new problems without remembering to scan"}
                action={admin ? { label: "Turn on", onClick: () => setScheduling(true) } : undefined} />
              <ChecklistItem done={scoped} title="Confirm what's in scope" sub={scoped ? `Confirmed by ${o?.scope.confirmed_by}` : "Needed only before your first report"}
                action={{ label: "Confirm", onClick: () => setScoping(true) }} />
            </ul>
          </section>
        </div>
      )}

      {tab === "reputation" && <ReputationPanel waiting={list.filter(needsProof)} onShowRecord={admin ? (id) => setFlow({ step: 2, targetId: id }) : undefined} />}

      {tab === "results" && <FindingsPanel />}

      {tab === "history" && <ScanHistory scans={scans.data ?? []} />}

      {tab === "systems" && (
        <Card title={plural(hosts.data?.length ?? 0, "system") + " found on the internet"} actions={<span className="text-xs text-ink-3">From the last scan</span>}>
          <Table
            tableId="attack-surface"
            head={[
              { label: "System", sort: "host", w: 320 },
              { label: "Open ports", sort: "ports", w: 260 },
              { label: "Issues", sort: "findings", w: 100, align: "right" },
              { label: "First seen", sort: "first", w: 130 },
            ]}
            sort={sortedHosts.sort}
            onSort={sortedHosts.onSort}
            loading={hosts.loading}
            rowCount={hosts.data?.length ?? 0}
            noun="systems"
            pageSize={50}
            empty={<Empty icon={Globe2} title="No systems found yet">Verify a domain or IP address and run a scan.</Empty>}
          >
            {sortedHosts.rows.map((h) => (
              <tr key={h.id}>
                <td className="px-3 py-2"><NameCell name={h.host} sub={h.ip && h.ip !== h.host ? h.ip : undefined} /></td>
                <td className="px-3 py-2">
                  {h.ports.length === 0 ? <None /> : <TextCell mono title={h.ports.map((p) => `${p.port} ${p.service}`).join(", ")}>{h.ports.map((p) => p.port).join(", ")}</TextCell>}
                </td>
                <td className="px-3 py-2">
                  {h.findings > 0 ? <Link className="block text-right tabular-nums text-accent hover:underline" to={`/attack-surface?tab=results&host=${encodeURIComponent(h.host)}`}>{h.findings}</Link> : <NumCell value={0} />}
                </td>
                <td className="px-3 py-2"><TextCell muted>{fmtTime(h.first_seen).split(",")[0]}</TextCell></td>
              </tr>
            ))}
          </Table>
        </Card>
      )}

      {tab === "targets" && (
        <Card
          title="Your domains and IP addresses"
          actions={
            <>
              <span className="text-xs text-ink-3">Only verified ones are scanned.</span>
              {admin && <Button variant="primary" onClick={() => setFlow({ step: 1 })}><Plus aria-hidden className="mr-1 inline h-3.5 w-3.5" />Add domains or IPs</Button>}
            </>
          }
        >
          {list.length === 0 ? (
            <Empty icon={Globe2} title="Nothing added yet">Add a domain you own and prove it with one DNS record.</Empty>
          ) : (
            <>
            <div className="-mx-4 -mt-4 flex items-center gap-3 border-b border-line px-4 py-2 text-xs uppercase tracking-wide text-ink-3" aria-hidden>
              <span className="w-[260px] shrink-0">Domain or IP</span>
              <span className="flex-1">Status</span>
              <span className="w-[140px] shrink-0">Schedule</span>
              <span className="w-[110px] shrink-0">Last scan</span>
              <span className="w-[150px] shrink-0 text-right">Action</span>
            </div>
            <ul className="-mx-4 -mb-4">{list.map((t) => <TargetRow key={t.id} t={t} lastSeen={lastSeenFor(t)} schedule={o?.schedule} now={now} admin={admin} analyst={can("analyst")} anyRunning={!!o?.running} scanning={runningTarget === t.value} onFlow={setFlow} onChange={() => { targets.reload(); ov.reload(); hosts.reload(); }} />)}</ul>
            </>
          )}
          <p className="mt-3 text-xs text-ink-3">{list.length} of {o?.limits.max_targets ?? 25} domains and IPs used. Ranges can be up to /24.</p>
          {domains.length === 0 && list.length > 0 && <p className="mt-3 text-xs text-ink-3">Tip: adding the domains your IP addresses serve lets them be verified automatically.</p>}
        </Card>
      )}

      {flow && <AddTargetsPanel start={flow} overview={o} max={o?.limits.max_targets ?? 25} onClose={() => setFlow(null)} onChanged={reloadAll} />}
      {scheduling && <ScheduleModal open onClose={() => setScheduling(false)} o={o} onSaved={reloadAll} />}
      {o && <ScopeModal open={scoping} onClose={() => setScoping(false)} scope={o.scope} canEdit={admin} onSaved={reloadAll} />}
    </div>
  );
}
