import { Check, Copy, Info } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { externalApi, type ExtOverview, type ExtScanProfile, type ExtTarget } from "../externalApi";
import { addable, classifyEntries, clock, needsProof, secondsToNextCheck, summarise, type Entry } from "../lib/addTargets";
import { errMsg, inputCls } from "../lib/externalUi";
import { SCAN_ZONE, utcToZone, zoneToUtc } from "../lib/scanWindow";
import { useApi } from "../lib/useApi";
import { Button, ErrorNote, Modal, Pill } from "./ui";

/** Where the panel opens: the Add step, the record of one (or every waiting) domain, or the settings of one target. */
export type FlowStart = { step: 1 } | { step: 2; targetId?: string } | { step: 3; targetId?: string };

const STEPS = ["Add", "Prove it's yours", "Scan settings"] as const;
const SENTRIGIS_NAME = "_sentrigis";

function StepIndicator({ step }: { step: 1 | 2 | 3 }) {
  return (
    <ol className="mb-4 flex flex-wrap items-center gap-x-2 gap-y-1 text-sm" aria-label="Steps">
      {STEPS.map((label, i) => {
        const n = i + 1;
        const done = n < step;
        const cur = n === step;
        return (
          <li key={label} aria-current={cur ? "step" : undefined} className="flex items-center gap-2">
            <span className={`flex h-5 w-5 items-center justify-center rounded-full text-xs font-semibold ${cur ? "bg-accent text-white" : done ? "bg-good/20 text-good" : "bg-surface-2 text-ink-3"}`}>
              {done ? <Check aria-hidden className="h-3 w-3" /> : n}
            </span>
            <span className={cur ? "font-semibold text-ink" : "text-ink-3"}>{label}</span>
            {n < 3 && <span aria-hidden className="mx-1 h-px w-6 bg-line" />}
          </li>
        );
      })}
    </ol>
  );
}

function CopyButton({ text, label }: { text: string; label: string }) {
  const [copied, setCopied] = useState(false);
  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      /* clipboard unavailable: the text stays selectable */
    }
  }
  return (
    <button type="button" onClick={() => void copy()} aria-label={`Copy ${label}`}
      className="inline-flex items-center gap-1 rounded border border-line bg-surface-1 px-2 py-1 text-xs font-medium text-ink-2 hover:text-ink focus:outline-none focus-visible:ring-2 focus-visible:ring-accent">
      {copied ? <Check aria-hidden className="h-3.5 w-3.5" /> : <Copy aria-hidden className="h-3.5 w-3.5" />}
      {copied ? "Copied" : "Copy"}
    </button>
  );
}

/** The existing consent for default-password checks (used by the Scan settings step and the Settings dialog). */
export function DefaultPasswordConsent({ subject, onClose, onConfirm }: { subject: string; onClose: () => void; onConfirm: () => void }) {
  const [ok, setOk] = useState(false);
  return (
    <Modal open onClose={onClose} title="Enable default-password checks">
      <p className="text-sm text-ink-2">
        The scanner will try a short built-in list of vendor-default credentials (at most a few attempts per login page) against {subject}. This can lock accounts
        or raise alerts in your monitoring. Your consent is recorded in the audit log.
      </p>
      <label className="mt-3 flex items-start gap-2 text-sm">
        <input type="checkbox" className="mt-1" checked={ok} onChange={(e) => setOk(e.target.checked)} />
        <span>I am authorised to test this target and consent to default-password checks.</span>
      </label>
      <div className="mt-4 flex justify-end gap-2">
        <Button onClick={onClose}>Cancel</Button>
        <Button variant="primary" disabled={!ok} onClick={onConfirm}>Enable</Button>
      </div>
    </Modal>
  );
}

// ----------------------------------------------------------------------------- step 1
function EntryRow({ e }: { e: Entry }) {
  const tag = e.kind === "domain" ? "Domain" : e.kind === "subdomain" ? "Subdomain" : e.kind === "ip" ? "IP address" : e.kind === "range" ? "IP range" : e.kind === "existing" ? "Added" : "Check this";
  return (
    <li className="flex items-start justify-between gap-3 px-3 py-2">
      <div className="min-w-0">
        <div className="truncate font-mono text-sm text-ink">{e.value || e.raw}</div>
        {e.kind === "invalid" ? <p role="alert" className="text-xs text-sev-high">{e.error}</p> : <p className="text-xs text-ink-3">{e.kind === "domain" ? `Domain · ${e.note}` : e.note}</p>}
      </div>
      <Pill tone={e.kind === "invalid" ? "critical" : e.kind === "domain" ? "info" : e.kind === "existing" || e.kind === "subdomain" ? "neutral" : "medium"}>{tag}</Pill>
    </li>
  );
}

// ----------------------------------------------------------------------------- step 2
function StatusBox({ t, now, startOnVerify }: { t: ExtTarget; now: number; startOnVerify: boolean }) {
  if (t.verified) {
    return (
      <div role="status" className="rounded-lg border border-good/40 bg-good/10 p-3 text-sm">
        <p className="font-semibold text-ink">Verified {t.verified_at ? clock(t.verified_at) : ""}.{startOnVerify ? " Your first scan starts now." : " You can scan it from Domains & IPs."}</p>
        {startOnVerify && <p className="text-ink-2">Results appear under Scan results.</p>}
      </div>
    );
  }
  if (t.check_state === "stopped") {
    return (
      <div role="status" className="rounded-lg border border-line bg-surface-2 p-3 text-sm">
        <p className="font-semibold text-ink">Stopped checking after 2 days</p>
        <p className="text-ink-2">We found no record. Add it, then choose Verify to check again and restart the 2 days.</p>
      </div>
    );
  }
  const s = secondsToNextCheck(t, now);
  const reason = t.last_check_reason;
  const heading = !t.last_check_at
    ? "Checking automatically: first check coming up"
    : reason === "wrong_code" ? "Found a Sentrigis code, but not this one"
      : reason === "wrong_name" ? "Record added under the wrong name"
        : reason === "no_answer" ? "Your DNS provider didn't answer"
          : "Checking automatically: not found yet";
  const detail = reason === "wrong_code" || reason === "wrong_name" ? t.last_check_error
    : reason === "no_answer" ? `We couldn't reach the DNS servers for ${t.value} just now. Nothing for you to change; we'll try again in a minute.`
      : null;
  const bad = reason === "wrong_code" || reason === "wrong_name";
  return (
    <div role="status" className={`space-y-1 rounded-lg border p-3 text-sm ${bad ? "border-sev-medium/50 bg-sev-medium/10" : "border-line bg-surface-2"}`}>
      <p className="font-semibold text-ink">{heading}</p>
      {detail && <p className="text-ink-2">{detail}</p>}
      <p className="text-ink-2">
        {t.last_check_at ? `Last checked ${clock(t.last_check_at)}, ` : ""}{s === null ? "next check soon" : `next check in ${s} seconds`}. DNS changes usually show within minutes but can take up to a few hours. We keep checking for 2 days and email you when it&apos;s verified, so you can close this.
      </p>
      <p className="text-xs text-ink-3">We ask your DNS provider directly, not a cached copy.</p>
    </div>
  );
}

function ProofBlock({ t, now, startOnVerify, many }: { t: ExtTarget; now: number; startOnVerify: boolean; many: boolean }) {
  const value = t.proof?.txt_value ?? "";
  return (
    <section className={many ? "space-y-3 rounded-lg border border-line p-3" : "space-y-3"} aria-label={`Prove ${t.value} is yours`}>
      {many && <h3 className="text-sm font-semibold text-ink">{t.value}</h3>}
      {!t.verified && (
        <>
          <p className="text-sm text-ink-2">Add this record where you manage DNS for <b className="text-ink">{t.value}</b>. It only proves you control the domain; it changes nothing else.</p>
          {t.dns_provider && <p className="text-sm text-ink-2">Your DNS is managed at: <b className="text-ink">{t.dns_provider}</b></p>}
          <div className="overflow-x-auto rounded-lg border border-line">
            <table className="w-full min-w-[460px] text-left text-sm">
              <thead className="bg-surface-2 text-xs uppercase tracking-wide text-ink-3">
                <tr><th className="px-3 py-1.5 font-medium">Type</th><th className="px-3 py-1.5 font-medium">Name / host</th><th className="px-3 py-1.5 font-medium">Value</th></tr>
              </thead>
              <tbody>
                <tr className="border-t border-line align-top">
                  <td className="px-3 py-2 font-mono">TXT</td>
                  <td className="px-3 py-2"><div className="flex items-center gap-2"><code className="font-mono">{SENTRIGIS_NAME}</code><CopyButton text={SENTRIGIS_NAME} label="record name" /></div></td>
                  <td className="px-3 py-2"><div className="flex flex-wrap items-center gap-2"><code className="break-all font-mono">{value}</code><CopyButton text={value} label="record value" /></div></td>
                </tr>
              </tbody>
            </table>
          </div>
          <p className="text-xs text-ink-3">
            Type only <code>{SENTRIGIS_NAME}</code> in the name box. Most providers add <code>.{t.value}</code> for you; if yours asks for the full name, use <code>{SENTRIGIS_NAME}.{t.value}</code>. A record of its own keeps your domain&apos;s other TXT records untouched.
          </p>
        </>
      )}
      <StatusBox t={t} now={now} startOnVerify={startOnVerify} />
    </section>
  );
}

// ----------------------------------------------------------------------------- step 3
const INTERVALS: [number, string][] = [[24, "Every day"], [168, "Every week"], [336, "Every 2 weeks"], [720, "Every 30 days"]];
const HOURS = Array.from({ length: 24 }, (_, h) => h);
const hh = (h: number) => `${String(h).padStart(2, "0")}:00`;
const PROFILE_CHOICES: { value: ExtScanProfile; title: string; text: string }[] = [
  { value: "quick", title: "Quick", text: "The 20 most common ports, TLS and web checks. Lightest on your systems." },
  { value: "standard", title: "Standard", text: "Common ports, websites, certificates and known flaws." },
];
const Label = ({ children }: { children: string }) => <h3 className="mb-1 text-xs font-semibold uppercase tracking-wide text-ink-3">{children}</h3>;

function SettingsStep({ targets, all, overview, startOnVerify, setStartOnVerify, onBack, onDone }: {
  targets: ExtTarget[];
  all: ExtTarget[];
  overview: ExtOverview | null | undefined;
  startOnVerify: boolean;
  setStartOnVerify: (v: boolean) => void;
  onBack: (() => void) | null;
  onDone: () => void;
}) {
  const first = targets[0];
  const sched = overview?.schedule;
  const hasWindow = first?.window_start_hour != null && first?.window_end_hour != null && first.window_start_hour !== first.window_end_hour;
  const [hours, setHours] = useState(sched?.enabled ? sched.interval_hours : 168);
  const [anyTime, setAnyTime] = useState(!hasWindow);
  const [from, setFrom] = useState(hasWindow ? utcToZone(first.window_start_hour as number) : 22);
  const [to, setTo] = useState(hasWindow ? utcToZone(first.window_end_hour as number) : 5);
  const [profile, setProfile] = useState<ExtScanProfile>(first?.scan_profile === "quick" ? "quick" : "standard");
  const [passwords, setPasswords] = useState(targets.length > 0 && targets.every((t) => t.default_password_checks));
  const [consent, setConsent] = useState(false);
  const [inScope, setInScope] = useState(true);
  const ips = targets.filter((t) => t.kind !== "domain" && t.approval_status !== "requested" && t.approval_status !== "approved");
  const [why, setWhy] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const short = ips.some((t) => (why[t.id] ?? "").trim().length < 20);
  const hasDomain = targets.some((t) => t.kind === "domain");
  const options = INTERVALS.some(([h]) => h === hours) ? INTERVALS : [...INTERVALS, [hours, `Every ${hours} hours`] as [number, string]];

  async function finish() {
    setBusy(true);
    setErr(null);
    try {
      if (!sched?.enabled || sched.interval_hours !== hours) await externalApi.setSchedule(true, hours);
      const start = anyTime ? null : zoneToUtc(from);
      const end = anyTime ? null : zoneToUtc(to);
      for (const t of targets) {
        if (t.scan_profile !== profile) await externalApi.setScanProfile(t.id, profile);
        const cur = t.window_start_hour != null && t.window_end_hour != null && t.window_start_hour !== t.window_end_hour;
        if (start !== (cur ? t.window_start_hour : null) || end !== (cur ? t.window_end_hour : null)) await externalApi.setWindow(t.id, start, end);
        if (passwords && !t.default_password_checks) await externalApi.setDefaultPasswords(t.id, true, true);
        if (!passwords && t.default_password_checks) await externalApi.setDefaultPasswords(t.id, false, false);
        if (!t.verified && t.scan_on_verify !== startOnVerify) await externalApi.setScanOnVerify(t.id, startOnVerify);
        if (ips.some((x) => x.id === t.id)) await externalApi.requestApproval(t.id, why[t.id] ?? "");
      }
      if (inScope) {
        const values = all.map((t) => t.value);
        const old = overview?.scope.text.trim() ?? "";
        const missing = values.filter((v) => !old.includes(v));
        const text = old ? (missing.length ? `${old}\nAdded: ${missing.join(", ")}` : old) : `Internet-facing scope: ${values.join(", ")}`;
        await externalApi.setScope(text, true);
      }
      onDone();
    } catch (e) {
      setErr(errMsg(e));
    } finally {
      setBusy(false);
    }
  }

  const sel = "h-8 rounded border border-line bg-surface-2 px-2 text-sm text-ink focus:outline-none focus-visible:ring-2 focus-visible:ring-accent disabled:opacity-50";
  return (
    <div className="space-y-4 text-sm">
      <p className="text-ink-2">We&apos;ve chosen settings that suit most organisations. Change anything now or later.</p>
      <div>
        <Label>How often, for all your domains</Label>
        <select aria-label="How often, for all your domains" className={`${inputCls} max-w-xs`} value={hours} onChange={(e) => setHours(Number(e.target.value))}>
          {options.map(([h, l]) => <option key={h} value={h}>{l}</option>)}
        </select>
        <p className="mt-1 text-xs text-ink-3">One schedule for your whole organisation. Finds new problems without anyone remembering to scan.</p>
      </div>
      <fieldset>
        <legend className="mb-1 text-xs font-semibold uppercase tracking-wide text-ink-3">When scans may run</legend>
        <div className="flex flex-wrap items-center gap-2">
          <label className="flex items-center gap-2"><input type="radio" name="flow-window" checked={anyTime} onChange={() => setAnyTime(true)} /> Any time</label>
          <label className="flex items-center gap-2"><input type="radio" name="flow-window" checked={!anyTime} onChange={() => setAnyTime(false)} /> Only between</label>
          <select aria-label="From hour" className={sel} disabled={anyTime} value={from} onChange={(e) => setFrom(Number(e.target.value))}>{HOURS.map((h) => <option key={h} value={h}>{hh(h)}</option>)}</select>
          and
          <select aria-label="To hour" className={sel} disabled={anyTime} value={to} onChange={(e) => setTo(Number(e.target.value))}>{HOURS.map((h) => <option key={h} value={h}>{hh(h)}</option>)}</select>
          <span className="text-ink-3">{SCAN_ZONE.label} time</span>
        </div>
        {!anyTime && from === to && <p role="alert" className="mt-1 text-xs text-sev-high">Choose two different hours, or pick Any time.</p>}
        <p className="mt-1 text-xs text-ink-3">Or pick hours, e.g. 22:00–05:00 {SCAN_ZONE.label} time, to stay out of busy periods.</p>
      </fieldset>
      <fieldset>
        <legend className="mb-1 text-xs font-semibold uppercase tracking-wide text-ink-3">How deep</legend>
        <div className="grid gap-2 sm:grid-cols-2">
          {PROFILE_CHOICES.map((p) => (
            <label key={p.value} className={`flex cursor-pointer items-start gap-2 rounded-lg border p-2.5 ${profile === p.value ? "border-accent bg-accent/5" : "border-line hover:bg-surface-2"}`}>
              <input type="radio" name="flow-profile" className="mt-1" checked={profile === p.value} onChange={() => setProfile(p.value)} />
              <span><span className="block font-medium text-ink">{p.title}</span><span className="block text-xs text-ink-3">{p.text}</span></span>
            </label>
          ))}
        </div>
      </fieldset>
      <div>
        <Label>Default passwords</Label>
        <label className="flex items-start gap-2">
          <input type="checkbox" className="mt-1" checked={passwords} onChange={(e) => (e.target.checked ? setConsent(true) : setPasswords(false))} />
          <span><span className="font-medium text-ink">{passwords ? "On" : "Off"}</span><span className="block text-xs text-ink-3">Tries a short list of factory passwords. Needs your consent; it can trigger lock-outs or alerts.</span></span>
        </label>
      </div>
      <label className="flex items-start gap-2 rounded-lg border border-line bg-surface-2 p-3">
        <input type="checkbox" className="mt-1" checked={inScope} onChange={(e) => setInScope(e.target.checked)} />
        <span><span className="font-medium text-ink">These are all the domains and IPs in scope.</span><span className="block text-xs text-ink-3">Reports list exactly this scope. You can add more any time.</span></span>
      </label>
      {ips.length > 0 && (
        <div className="space-y-3">
          {ips.map((t) => {
            const len = (why[t.id] ?? "").trim().length;
            return (
              <div key={t.id}>
                <label htmlFor={`why-${t.id}`} className="mb-1 block font-medium text-ink">{t.value}: why may you scan it?</label>
                <textarea id={`why-${t.id}`} rows={2} className={inputCls} value={why[t.id] ?? ""} onChange={(e) => setWhy({ ...why, [t.id]: e.target.value })}
                  placeholder="e.g. Our office firewall; the address is assigned to us by our ISP." />
                {len > 0 && len < 20 && <p role="alert" className="text-xs text-sev-high">Say a little more (at least 20 characters).</p>}
              </div>
            );
          })}
          <p className="text-xs text-ink-3">A Sentrigis administrator approves IP addresses. Domains don&apos;t need this.</p>
        </div>
      )}
      <ErrorNote error={err} />
      <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line pt-3">
        <div>{onBack && <Button onClick={onBack}>Back</Button>}</div>
        <div className="flex flex-wrap items-center gap-3">
          <label className="flex items-center gap-2 text-xs text-ink-2">
            <input type="checkbox" checked={startOnVerify} onChange={(e) => setStartOnVerify(e.target.checked)} />
            First scan starts as soon as the {hasDomain ? "domain is verified" : "IP is approved"}
          </label>
          <Button variant="primary" disabled={busy || short || (!anyTime && from === to)} onClick={() => void finish()}>Finish</Button>
        </div>
      </div>
      {consent && <DefaultPasswordConsent subject={targets.map((t) => t.value).join(", ")} onClose={() => setConsent(false)} onConfirm={() => { setPasswords(true); setConsent(false); }} />}
    </div>
  );
}

// ----------------------------------------------------------------------------- the panel
export function AddTargetsPanel({ start, overview, max, onClose, onChanged }: {
  start: FlowStart;
  overview: ExtOverview | null | undefined;
  max: number;
  onClose: () => void;
  onChanged: () => void;
}) {
  const targets = useApi(externalApi.targets, [], 5000); // the panel polls while it is open
  const all = useMemo(() => targets.data ?? [], [targets.data]);
  const [step, setStep] = useState<1 | 2 | 3>(start.step);
  const fromAdd = start.step === 1;
  const [text, setText] = useState("");
  const [ids, setIds] = useState<string[] | null>(start.step === 1 ? [] : "targetId" in start && start.targetId ? [start.targetId] : null);
  const [serverErr, setServerErr] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [startOnVerify, setStartOnVerify] = useState(true);
  const [now, setNow] = useState(() => Date.now());

  useEffect(() => {
    const t = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, []);
  // Opened for "every domain waiting for proof": remember which, so a verified one stays visible.
  useEffect(() => {
    if (ids === null && targets.data) setIds(targets.data.filter(needsProof).map((t) => t.id));
  }, [ids, targets.data]);

  const entries = useMemo<Entry[]>(() => classifyEntries(text, all, max).map((e) => (serverErr[e.value] ? { ...e, kind: "invalid", error: serverErr[e.value] } : e)), [text, all, max, serverErr]);
  const session = all.filter((t) => ids?.includes(t.id));
  const proofs = session.filter((t) => t.kind === "domain");
  const invalid = entries.some((e) => e.kind === "invalid");
  const toAdd = addable(entries);
  const knownInList = entries.filter((e) => e.kind === "existing");
  const verifiedAll = proofs.length > 0 && proofs.every((t) => t.verified);

  async function addAll() {
    setBusy(true);
    setErr(null);
    const made: string[] = [];
    const errors: Record<string, string> = {};
    for (const e of toAdd) {
      try {
        made.push((await externalApi.addTarget(e.value, startOnVerify)).id);
      } catch (x) {
        errors[e.value] = errMsg(x);
      }
    }
    for (const e of knownInList) {
      const t = all.find((x) => x.value === e.value);
      if (t) made.push(t.id);
    }
    setIds([...(ids ?? []), ...made]);
    setServerErr(errors);
    await targets.reload();
    onChanged();
    setBusy(false);
    if (Object.keys(errors).length > 0) return;
    const fresh = await externalApi.targets().catch(() => all);
    const mine = fresh.filter((t) => [...(ids ?? []), ...made].includes(t.id));
    setStep(mine.some(needsProof) ? 2 : 3);
  }

  async function verifyNow() {
    setBusy(true);
    setErr(null);
    try {
      for (const t of proofs.filter((x) => !x.verified)) {
        if (t.check_state === "stopped") await externalApi.checkAgain(t.id);
        else await externalApi.verify(t.id);
      }
      await targets.reload();
      onChanged();
    } catch (e) {
      setErr(errMsg(e));
    } finally {
      setBusy(false);
    }
  }

  const title = step === 1 ? "Add domains or IP addresses" : step === 2 ? (proofs.length === 1 ? `Prove ${proofs[0].value} is yours` : "Prove it's yours") : "Scan settings";
  const ready = ids !== null && (targets.data !== null || step === 1);
  return (
    <Modal open onClose={onClose} title={title} size="lg">
      <StepIndicator step={step} />
      {step === 1 && (
        <div className="space-y-3">
          <div>
            <label htmlFor="add-entries" className="mb-1 block text-sm font-medium text-ink">What should we scan?</label>
            <textarea id="add-entries" rows={4} className={`${inputCls} font-mono`} value={text} onChange={(e) => { setText(e.target.value); setServerErr({}); }}
              placeholder={"example.com\nshop.example.com\n203.0.113.40"} />
            <p className="mt-1 text-xs text-ink-3">One per line, or separated by commas. Subdomains of a domain you verify are included automatically.</p>
          </div>
          {entries.length > 0 && <ul className="divide-y divide-line rounded-lg border border-line" aria-label="What we found in your list">{entries.map((e, i) => <EntryRow key={`${e.value}-${i}`} e={e} />)}</ul>}
          <p className="flex items-start gap-2 rounded-lg bg-surface-2 p-3 text-xs text-ink-2">
            <Info aria-hidden className="mt-0.5 h-3.5 w-3.5 shrink-0" />
            The scan looks from the internet, the way an attacker would. It never logs in, never changes anything and never tries to break in.
          </p>
          <ErrorNote error={err} />
          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line pt-3">
            <span className="text-sm text-ink-2" aria-live="polite">{invalid ? "Fix the lines marked above to continue." : summarise(entries)}</span>
            <div className="flex gap-2">
              <Button onClick={onClose}>Cancel</Button>
              <Button variant="primary" disabled={busy || invalid || (toAdd.length === 0 && knownInList.length === 0)} onClick={() => void addAll()}>Continue</Button>
            </div>
          </div>
        </div>
      )}
      {step === 2 && (
        <div className="space-y-4">
          {!ready || proofs.length === 0 ? (
            <p className="py-6 text-center text-sm text-ink-3" role="status">{targets.loading || ids === null ? "Loading…" : "Nothing is waiting for a DNS record."}</p>
          ) : (
            proofs.map((t) => <ProofBlock key={t.id} t={t} now={now} startOnVerify={startOnVerify} many={proofs.length > 1} />)
          )}
          <ErrorNote error={err ?? targets.error} />
          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line pt-3">
            <div>{fromAdd ? <Button onClick={() => setStep(1)}>Back</Button> : <Button onClick={onClose}>Close</Button>}</div>
            <div className="flex gap-2">
              <Button onClick={() => setStep(3)} disabled={session.length === 0}>Continue to scan settings</Button>
              <Button variant="primary" disabled={busy || verifiedAll || proofs.length === 0} onClick={() => void verifyNow()}>{busy ? "Checking…" : "Verify"}</Button>
            </div>
          </div>
        </div>
      )}
      {step === 3 && (
        <SettingsStep key={session.map((t) => t.id).join(",")} targets={session} all={all} overview={overview} startOnVerify={startOnVerify} setStartOnVerify={setStartOnVerify}
          onBack={proofs.length > 0 ? () => setStep(2) : fromAdd ? () => setStep(1) : null} onDone={() => { onChanged(); onClose(); }} />
      )}
    </Modal>
  );
}
