import { useState, type ReactNode } from "react";
import { useAuth } from "../auth/context";
import type { OverrideBody } from "../externalApi";
import { addDays, addMonths, fmtDay } from "../lib/dates";
import { errMsg, inputCls } from "../lib/externalUi";
import { Button, ErrorNote, Modal, SeverityBadge } from "./ui";

type Choice = "30" | "90" | "180" | "custom";
const CHOICES: { value: Choice; label: string }[] = [
  { value: "30", label: "30 days" },
  { value: "90", label: "90 days" },
  { value: "180", label: "6 months" },
  { value: "custom", label: "Pick a date" },
];
const cap = (s: string) => s[0].toUpperCase() + s.slice(1);

/**
 * "Handle this finding": accept the risk for now, or change its severity, until a date. Never open-ended: an end date
 * is always chosen. Used for attack-surface findings and for vulnerabilities (`area`); `fixedScope` is for a page
 * about one CVE, where the choice always covers it everywhere.
 */
export function HandleFindingDialog({ open, onClose, area, summary, severity, fixedScope, onSubmit }: {
  open: boolean;
  onClose: () => void;
  area: "external" | "vulnerability";
  /** The finding summary box. */
  summary: ReactNode;
  severity: string;
  fixedScope?: "all";
  /** Resolves when saved; the dialog then closes. */
  onSubmit: (body: OverrideBody) => Promise<unknown>;
}) {
  const email = useAuth().user?.email ?? "you";
  const [kind, setKind] = useState<"accept" | "severity">("accept");
  const [newSeverity, setNewSeverity] = useState("");
  const [scope, setScope] = useState<"this" | "all">(fixedScope ?? "this");
  const [choice, setChoice] = useState<Choice>("90");
  const [picked, setPicked] = useState("");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const severities = (area === "external" ? ["critical", "high", "medium", "low", "info"] : ["critical", "high", "medium", "low"]).filter((s) => s !== severity);
  const chosenSeverity = newSeverity || severities[severities.length - 1];
  const tomorrow = addDays(1);
  const max = addDays(365);
  const until = choice === "custom" ? picked : choice === "180" ? addMonths(6) : addDays(Number(choice));
  const dateOk = !!until && until >= tomorrow && until <= max;
  const when = until ? fmtDay(until) : "…";
  const everywhere = (area === "external" ? "All hosts" : "Everywhere in your organisation");
  const here = area === "external" ? "This host and port only" : "This device only";

  async function save() {
    setBusy(true);
    setErr(null);
    try {
      await onSubmit({ kind, ...(kind === "severity" ? { new_severity: chosenSeverity } : {}), scope: kind === "severity" || fixedScope ? scope : "this", reason: reason.trim(), until });
      setReason("");
      onClose();
    } catch (e) {
      setErr(errMsg(e));
    } finally {
      setBusy(false);
    }
  }

  const card = (value: "accept" | "severity", title: string, text: string) => (
    <label className={`flex cursor-pointer items-start gap-2 rounded-lg border p-3 ${kind === value ? "border-accent bg-accent/5" : "border-line hover:bg-surface-2"}`}>
      <input type="radio" name="handle-kind" className="mt-1" checked={kind === value} onChange={() => setKind(value)} />
      <span>
        <span className="block text-sm font-medium text-ink">{title}</span>
        <span className="block text-xs text-ink-3">{text}</span>
      </span>
    </label>
  );

  return (
    <Modal open={open} onClose={onClose} title="Handle this finding">
      <div className="space-y-4 text-sm">
        <div className="rounded-lg border border-line bg-surface-2 p-3">
          <div className="flex items-center gap-2">
            <SeverityBadge severity={severity} />
            <div className="min-w-0 flex-1">{summary}</div>
          </div>
        </div>
        <fieldset className="space-y-2">
          <legend className="mb-1 font-medium text-ink">What do you want to do?</legend>
          {card("accept", "Accept the risk for now", "It stays listed but no longer counts as open, and no alerts are sent.")}
          {card("severity", "Change its severity", "For example, High to Low because a firewall rule limits who can reach it.")}
        </fieldset>
        {kind === "severity" && (
          <div className="grid gap-3 sm:grid-cols-2">
            <label className="block">
              <span className="mb-1 block font-medium text-ink-2">New severity</span>
              <select className={inputCls} value={chosenSeverity} onChange={(e) => setNewSeverity(e.target.value)}>
                {severities.map((s) => <option key={s} value={s}>{cap(s)}</option>)}
              </select>
            </label>
            {fixedScope ? (
              <div>
                <span className="mb-1 block font-medium text-ink-2">Applies to</span>
                <p className="py-1.5 text-ink">{everywhere}</p>
              </div>
            ) : (
              <label className="block">
                <span className="mb-1 block font-medium text-ink-2">Applies to</span>
                <select className={inputCls} value={scope} onChange={(e) => setScope(e.target.value as "this" | "all")}>
                  <option value="this">{here}</option>
                  <option value="all">{everywhere}</option>
                </select>
              </label>
            )}
          </div>
        )}
        <div>
          <span className="mb-1 block font-medium text-ink-2" id="handle-until">Until</span>
          <div role="group" aria-labelledby="handle-until" className="inline-flex flex-wrap overflow-hidden rounded border border-line">
            {CHOICES.map((c) => (
              <button key={c.value} type="button" aria-pressed={choice === c.value} onClick={() => setChoice(c.value)}
                className={`px-3 py-1.5 text-sm font-medium focus:outline-none focus-visible:ring-2 focus-visible:ring-accent ${choice === c.value ? "bg-accent text-white" : "bg-surface-2 text-ink-2 hover:bg-line"}`}>
                {c.label}
              </button>
            ))}
          </div>
          {choice === "custom" && (
            <input type="date" aria-label="End date" className={`${inputCls} mt-2 max-w-[11rem]`} min={tomorrow} max={max} value={picked} onChange={(e) => setPicked(e.target.value)} />
          )}
          <p className="mt-1 text-xs text-ink-3">On {when} the finding reopens by itself and you get an email a week before.</p>
        </div>
        <label className="block">
          <span className="mb-1 block font-medium text-ink-2">Reason</span>
          <textarea rows={3} maxLength={1000} className={inputCls} value={reason} onChange={(e) => setReason(e.target.value)} />
          <span className="mt-1 block text-xs text-ink-3">Required. Shown in reports and the audit log.</span>
        </label>
        <p className="rounded-lg bg-surface-2 p-3 text-xs text-ink-2" role="note">
          {kind === "accept"
            ? `Accepted by ${email} until ${when}.${area === "external" ? " PCI report shows it as an exception with this reason." : ""}`
            : `Rated ${cap(chosenSeverity)} instead of ${cap(severity)} by ${email} until ${when}.`}
        </p>
        <ErrorNote error={err} />
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" disabled={busy || !dateOk || !reason.trim()} onClick={() => void save()}>
            {kind === "accept" ? `Accept until ${when}` : `Change severity until ${when}`}
          </Button>
        </div>
      </div>
    </Modal>
  );
}
