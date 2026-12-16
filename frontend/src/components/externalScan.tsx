import { useState } from "react";
import { Link } from "react-router-dom";
import { externalApi, type ExtChangeRow, type ExtScan, type ExtScanProfile, type ExtTarget } from "../externalApi";
import { fmtDay } from "../lib/dates";
import { errMsg } from "../lib/externalUi";
import { SCAN_ZONE, utcToZone, zoneToUtc } from "../lib/scanWindow";
import { useApi } from "../lib/useApi";
import { useUrlState } from "../lib/useUrlState";
import { DefaultPasswordConsent } from "./addTargets";
import { Button, Empty, ErrorNote, Modal, Pill, PillRow, type PillTone } from "./ui";

const cap = (s: string) => s[0].toUpperCase() + s.slice(1);
const SEV_TONE: Record<string, PillTone> = { critical: "critical", high: "high", medium: "medium", low: "neutral", info: "neutral" };
const when = (iso: string) => new Date(iso).toLocaleString(undefined, { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });

// ----------------------------------------------------------------------------- scan profile and window
const PROFILES: { value: ExtScanProfile; title: string; text: string }[] = [
  { value: "quick", title: "Quick", text: "The 20 most common ports, TLS and web checks. Lightest on your systems." },
  { value: "standard", title: "Standard (recommended)", text: "115 ports and every check. This is today's scan." },
  { value: "deep", title: "Deep", text: "All TCP ports, key UDP services (SNMP, VPN, DNS, NTP, SIP), mail server encryption and IPv6. Takes much longer." },
];

const HOURS = Array.from({ length: 24 }, (_, h) => h);
const hh = (h: number) => `${String(h).padStart(2, "0")}:00`;

/** "Scan settings · <target>": scan profile and the window scheduled scans wait for (shown and edited in Lagos time, stored in UTC). */
export function ScanSettingsDialog({ t, onClose, onSaved }: { t: ExtTarget; onClose: () => void; onSaved: () => void }) {
  const hasWindow = t.window_start_hour != null && t.window_end_hour != null && t.window_start_hour !== t.window_end_hour;
  const [profile, setProfile] = useState<ExtScanProfile>(t.scan_profile);
  const [anyTime, setAnyTime] = useState(!hasWindow);
  const [from, setFrom] = useState(hasWindow ? utcToZone(t.window_start_hour as number) : 1);
  const [to, setTo] = useState(hasWindow ? utcToZone(t.window_end_hour as number) : 5);
  const [passwords, setPasswords] = useState(t.default_password_checks);
  const [consent, setConsent] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  async function save() {
    setBusy(true);
    setErr(null);
    try {
      if (passwords !== t.default_password_checks) await externalApi.setDefaultPasswords(t.id, passwords, passwords);
      if (profile !== t.scan_profile) await externalApi.setScanProfile(t.id, profile);
      const start = anyTime ? null : zoneToUtc(from);
      const end = anyTime ? null : zoneToUtc(to);
      if (start !== (hasWindow ? t.window_start_hour : null) || end !== (hasWindow ? t.window_end_hour : null)) await externalApi.setWindow(t.id, start, end);
      onSaved();
      onClose();
    } catch (e) {
      setErr(errMsg(e));
    } finally {
      setBusy(false);
    }
  }

  const sel = "h-8 rounded border border-line bg-surface-2 px-2 text-sm text-ink focus:outline-none focus-visible:ring-2 focus-visible:ring-accent disabled:opacity-50";
  return (
    <Modal open onClose={onClose} title={`Scan settings · ${t.value}`}>
      <div className="space-y-4 text-sm">
        <fieldset className="space-y-2">
          <legend className="mb-1 font-medium text-ink">Scan profile</legend>
          {PROFILES.map((p) => {
            const soon = p.value === "deep";
            return (
              <label key={p.value} className={`flex items-start gap-2 rounded-lg border p-3 ${soon ? "cursor-not-allowed opacity-60" : "cursor-pointer"} ${profile === p.value ? "border-accent bg-accent/5" : "border-line hover:bg-surface-2"}`}>
                <input type="radio" name="scan-profile" className="mt-1" checked={profile === p.value} disabled={soon} onChange={() => setProfile(p.value)} />
                <span className="min-w-0">
                  <span className="flex items-center gap-2 text-sm font-medium text-ink">{p.title}{soon && <Pill>Coming soon</Pill>}</span>
                  <span className="block text-xs text-ink-3">{p.text}</span>
                </span>
              </label>
            );
          })}
        </fieldset>
        <fieldset className="space-y-2">
          <legend className="mb-1 font-medium text-ink">When can we scan?</legend>
          <label className="flex items-center gap-2">
            <input type="radio" name="scan-window" checked={anyTime} onChange={() => setAnyTime(true)} /> Any time
          </label>
          <div className="flex flex-wrap items-center gap-2">
            <label className="flex items-center gap-2">
              <input type="radio" name="scan-window" checked={!anyTime} onChange={() => setAnyTime(false)} /> Only between
            </label>
            <select aria-label="From hour" className={sel} disabled={anyTime} value={from} onChange={(e) => setFrom(Number(e.target.value))}>
              {HOURS.map((h) => <option key={h} value={h}>{hh(h)}</option>)}
            </select>
            and
            <select aria-label="To hour" className={sel} disabled={anyTime} value={to} onChange={(e) => setTo(Number(e.target.value))}>
              {HOURS.map((h) => <option key={h} value={h}>{hh(h)}</option>)}
            </select>
            <span className="text-ink-3">{SCAN_ZONE.label} time</span>
          </div>
          {!anyTime && from === to && <p role="alert" className="text-xs text-sev-high">Choose two different hours, or pick Any time.</p>}
          <p className="text-xs text-ink-3">Scheduled scans wait for this window. &quot;Scan now&quot; and retests still run straight away.</p>
        </fieldset>
        <div className="rounded border border-line bg-surface-2 p-3">
          <label className="flex items-start gap-2">
            <input type="checkbox" className="mt-1" checked={passwords} onChange={(e) => (e.target.checked ? setConsent(true) : setPasswords(false))} />
            <span>
              <span className="font-medium text-ink">Check for vendor default passwords (optional)</span>
              <span className="block text-xs text-ink-3">
                Off by default. Tries a few well-known default logins on HTTP Basic admin pages, slowly, and stops at the first success. The passwords tried are never stored or shown.
                {t.consent_by && ` Enabled by ${t.consent_by} on ${when(t.consent_at as string)}.`}
              </span>
            </span>
          </label>
        </div>
        <ErrorNote error={err} />
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" disabled={busy || (!anyTime && from === to)} onClick={() => void save()}>Save</Button>
        </div>
      </div>
      {consent && <DefaultPasswordConsent subject={t.value} onClose={() => setConsent(false)} onConfirm={() => { setPasswords(true); setConsent(false); }} />}
    </Modal>
  );
}

// ----------------------------------------------------------------------------- scan history
const triggerLabel = (s: ExtScan) =>
  s.trigger === "scheduled" ? "Scheduled" : s.trigger === "manual" ? "Manual" : s.trigger === "retest" ? `Retest by ${s.started_by ?? "someone"}` : s.trigger === "target" ? "Target" : cap(s.trigger);

function resultLabel(s: ExtScan): string {
  if (s.status === "running") return "Running…";
  if (s.status === "failed") return "Failed";
  return s.result === "fail" ? "Would fail PCI" : s.result === "pass" ? "Would pass PCI" : "";
}

function changeSummary(s: ExtScan): string {
  if (s.first) return "First scan";
  const c = s.changes;
  if (!c) return "";
  if (c.new + c.fixed + c.reopened === 0) return "No changes";
  return `${c.new} new · ${c.fixed} fixed · ${c.reopened} reopened`;
}

function Tile({ label, value }: { label: string; value: number }) {
  return (
    <div className="rounded-lg border border-line bg-surface-1 px-3 py-2">
      <div className="text-[11px] font-medium uppercase tracking-wide text-ink-3">{label}</div>
      <div className="mt-0.5 text-xl font-semibold tabular-nums text-ink">{value}</div>
    </div>
  );
}

const SHOWN = 5;

function Section({ kind, title, rows }: { kind: "new" | "fixed" | "reopened"; title: string; rows: ExtChangeRow[] }) {
  const [all, setAll] = useState(false);
  if (rows.length === 0) return null;
  const shown = all ? rows : rows.slice(0, SHOWN);
  return (
    <section aria-label={title}>
      <h3 className="mb-1 text-xs font-semibold uppercase tracking-wide text-ink-3">{title} · {rows.length}</h3>
      <ul className="divide-y divide-line rounded-lg border border-line bg-surface-1">
        {shown.map((r) => (
          <li key={r.id} className="flex items-center gap-3 px-3 py-2">
            <PillRow><Pill tone={SEV_TONE[r.severity] ?? "neutral"}>{cap(r.severity)}</Pill></PillRow>
            <div className="min-w-0 flex-1">
              <Link to={`/attack-surface/findings/${r.id}`} className="block truncate text-sm font-medium text-ink hover:text-accent hover:underline" title={r.title}>{r.title}</Link>
              <span className="block truncate font-mono text-xs text-ink-3">{r.host}{r.port ? ` · port ${r.port}` : ""}</span>
            </div>
          </li>
        ))}
      </ul>
      {rows.length > SHOWN && (
        <p className="mt-1 text-xs text-ink-3">
          {all ? (
            <button type="button" className="text-accent hover:underline" onClick={() => setAll(false)}>Show fewer</button>
          ) : (
            <>+ {rows.length - SHOWN} more {kind} · <button type="button" className="text-accent hover:underline" onClick={() => setAll(true)}>Show all</button></>
          )}
        </p>
      )}
    </section>
  );
}

function ChangesPanel({ scanId }: { scanId: string }) {
  const { data: d, error } = useApi(() => externalApi.scanChanges(scanId), [scanId]);
  if (!d) return <ErrorNote error={error} />;
  const date = fmtDay(d.scan.started_at);
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 className="text-lg font-semibold tracking-tight text-ink">What changed on {date}</h2>
          <p className="text-sm text-ink-3">{d.compared_with ? `Compared with the scan on ${fmtDay(d.compared_with.started_at)}` : "First scan"}</p>
        </div>
        <a className="rounded border border-line bg-surface-2 px-3 py-1.5 text-sm font-medium text-ink hover:bg-line" href={externalApi.scanChangesPdfUrl(scanId)}>Download as PDF</a>
      </div>
      {!d.history_available ? (
        <p className="rounded-lg border border-line bg-surface-2 p-3 text-sm text-ink-2">Change details are kept for scans from {fmtDay(d.history_since)} onwards.</p>
      ) : (
        <>
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
            <Tile label="New" value={d.counts.new} />
            <Tile label="Fixed" value={d.counts.fixed} />
            <Tile label="Reopened" value={d.counts.reopened} />
            <Tile label="Still open" value={d.counts.still_open} />
            <Tile label="New system found" value={d.counts.new_systems} />
          </div>
          {d.new_systems.length > 0 && <p className="text-xs text-ink-3">New systems: {d.new_systems.slice(0, 10).join(", ")}{d.new_systems.length > 10 ? ` and ${d.new_systems.length - 10} more` : ""}</p>}
          <Section kind="new" title="NEW" rows={d.new} />
          <Section kind="fixed" title="FIXED" rows={d.fixed} />
          <Section kind="reopened" title="REOPENED" rows={d.reopened} />
        </>
      )}
    </div>
  );
}

/** The Scan history tab: the scans on the left, what the chosen one changed on the right. */
export function ScanHistory({ scans }: { scans: ExtScan[] }) {
  const [picked, setPicked] = useUrlState("scan");
  const current = scans.find((s) => s.id === picked) ?? scans[0];
  if (scans.length === 0) return <Empty title="No scans yet">Run a scan to start your history.</Empty>;
  return (
    <div className="grid gap-4 lg:grid-cols-[minmax(0,22rem)_minmax(0,1fr)]">
      <nav aria-label="Scans" className="rounded-xl border border-line bg-surface-1">
        <h2 className="border-b border-line px-4 py-2 text-sm font-semibold text-ink">Scans</h2>
        <ul className="max-h-[70vh] overflow-y-auto">
          {scans.map((s) => (
            <li key={s.id} className="border-b border-line last:border-0">
              <button
                type="button"
                aria-current={current?.id === s.id}
                onClick={() => setPicked(s.id)}
                className={`block w-full px-4 py-2.5 text-left focus:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-accent ${current?.id === s.id ? "bg-accent/10" : "hover:bg-surface-2"}`}
              >
                <span className="flex items-baseline justify-between gap-2">
                  <span className="text-sm font-semibold text-ink">{when(s.started_at)}</span>
                  <span className="text-xs text-ink-3">{triggerLabel(s)}</span>
                </span>
                <span className="mt-0.5 flex items-baseline justify-between gap-2 text-xs text-ink-2">
                  <span>{s.hosts} {s.hosts === 1 ? "system" : "systems"}</span>
                  <span className={s.result === "fail" ? "text-sev-high" : s.result === "pass" ? "text-good" : "text-ink-3"}>{resultLabel(s)}</span>
                </span>
                <span className="mt-0.5 block text-xs text-ink-3">{changeSummary(s)}</span>
              </button>
            </li>
          ))}
        </ul>
      </nav>
      <section className="min-w-0 rounded-xl border border-line bg-surface-1 p-4">{current && <ChangesPanel scanId={current.id} />}</section>
    </div>
  );
}
