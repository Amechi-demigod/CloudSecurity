import { Check, ChevronDown, Search, SlidersHorizontal } from "lucide-react";
import { useEffect, useId, useMemo, useRef, useState, type ReactNode } from "react";

import { multiSummary, resolveGroups, type MultiGroup, type MultiOption, type ResolvedGroup } from "../../lib/multiFilter";

export type PillTone = "neutral" | "critical" | "high" | "medium" | "good" | "info";

const PILL_TONE: Record<PillTone, string> = {
  neutral: "border-line bg-surface-2 text-ink-2",
  critical: "border-sev-critical/60 bg-sev-critical/10 text-sev-critical",
  high: "border-sev-high/60 bg-sev-high/10 text-sev-high",
  medium: "border-sev-medium/60 bg-sev-medium/10 text-sev-medium",
  good: "border-good/60 bg-good/10 text-good",
  info: "border-accent/50 bg-accent/10 text-accent",
};

const PILL_ICON: Record<PillTone, string> = { neutral: "", critical: "!", high: "!", medium: "~", good: "✓", info: "i" };

/**
 * One-word status pill: 22px high, never wraps, an icon when the colour carries meaning (never colour alone).
 * Use it for state only ("Internet", "Sensitive", "New", "Not registered").
 */
export function Pill({ tone = "neutral", children, title, ariaLabel, plain, boxed }: { tone?: PillTone; children: ReactNode; title?: string; ariaLabel?: string; plain?: boolean; boxed?: boolean }) {
  const icon = plain ? undefined : PILL_ICON[tone];
  return (
    <span data-pill={tone} data-pill-boxed={boxed ? "" : undefined} title={title} role={ariaLabel ? "img" : undefined} aria-label={ariaLabel} className={`inline-flex h-[22px] items-center gap-1 whitespace-nowrap rounded-full border px-2 text-xs font-medium ${PILL_TONE[tone]}`}>
      {icon && (
        <span aria-hidden data-pill-icon className="text-[10px] font-bold leading-none">
          {icon}
        </span>
      )}
      {children}
    </span>
  );
}

const CONTROL = "h-8 rounded border border-line bg-surface-2 text-sm text-ink focus:outline-none focus-visible:ring-2 focus-visible:ring-accent";

/** 32px search box for a filter bar. */
export function FilterSearch({ value, onChange, placeholder, label = "Search" }: { value: string; onChange: (v: string) => void; placeholder?: string; label?: string }) {
  return (
    <label className="relative">
      <span className="sr-only">{label}</span>
      <Search aria-hidden className="pointer-events-none absolute left-2 top-2 h-4 w-4 text-ink-3" />
      <input type="search" value={value} onChange={(e) => onChange(e.target.value)} placeholder={placeholder ?? label} className={`${CONTROL} w-56 pl-8 pr-2`} />
    </label>
  );
}

/** 32px select with the filter name inside it ("Type  All"). */
export function FilterSelect({ label, value, onChange, options }: { label: string; value: string; onChange: (v: string) => void; options: (string | { value: string; label: string })[] }) {
  return (
    <label className={`inline-flex items-center gap-1.5 pl-2 text-xs text-ink-3 ${CONTROL}`}>
      <span className="whitespace-nowrap">{label}</span>
      <select value={value} onChange={(e) => onChange(e.target.value)} className="h-full max-w-[11rem] rounded bg-transparent pr-1 text-sm text-ink focus:outline-none">
        {options.map((o) =>
          typeof o === "string" ? (
            <option key={o} value={o}>
              {o || "All"}
            </option>
          ) : (
            <option key={o.value} value={o.value}>
              {o.label}
            </option>
          ),
        )}
      </select>
    </label>
  );
}

function GroupBox({ checked, indeterminate, onChange, label }: { checked: boolean; indeterminate: boolean; onChange: () => void; label: string }) {
  const ref = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (ref.current) ref.current.indeterminate = indeterminate;
  }, [indeterminate]);
  return <input ref={ref} type="checkbox" checked={checked} onChange={onChange} aria-label={label} className="h-4 w-4 accent-[var(--color-accent)]" />;
}

/**
 * 32px multi-select with the filter name inside it ("Type  All"). The popover has a search box (more than 8
 * options), tick boxes, optional groups (a group box ticks / unticks all its members, "mixed" when some are
 * ticked) and Clear / Done. Escape or Done closes it and returns focus to the button.
 */
export function FilterMulti({ label, values, onChange, options, groups, searchAfter = 8 }: { label: string; values: string[]; onChange: (v: string[]) => void; options: MultiOption[]; groups?: MultiGroup[]; searchAfter?: number }) {
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState("");
  const btn = useRef<HTMLButtonElement>(null);
  const box = useRef<HTMLDivElement>(null);
  const id = useId();
  const resolved = useMemo(() => resolveGroups(groups, options), [groups, options]);
  const sel = useMemo(() => new Set(values), [values]);
  // Values in the URL that are not (or no longer) an option still count and can be unticked.
  const all = useMemo<MultiOption[]>(() => {
    const have = new Set(options.map((o) => o.value));
    return [...options, ...values.filter((v) => !have.has(v)).map((v) => ({ value: v, label: v }))];
  }, [options, values]);
  const byValue = useMemo(() => new Map(all.map((o) => [o.value, o])), [all]);

  const close = (refocus = true) => {
    setOpen(false);
    setQ("");
    if (refocus) btn.current?.focus();
  };
  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (!box.current?.contains(e.target as Node) && !btn.current?.contains(e.target as Node)) {
        setOpen(false);
        setQ("");
      }
    };
    document.addEventListener("mousedown", onDown);
    return () => document.removeEventListener("mousedown", onDown);
  }, [open]);

  const toggle = (v: string) => onChange(sel.has(v) ? values.filter((x) => x !== v) : [...values, v]);
  const toggleGroup = (g: ResolvedGroup) => {
    const on = g.members.every((m) => sel.has(m));
    onChange(on ? values.filter((v) => !g.members.includes(v)) : [...new Set([...values, ...g.members])]);
  };
  const needle = q.trim().toLowerCase();
  const match = (o: MultiOption) => !needle || o.label.toLowerCase().includes(needle);
  const grouped = new Set(resolved.flatMap((g) => g.members));
  const sections = [...new Set(resolved.map((g) => g.section ?? ""))];
  const loose = all.filter((o) => !grouped.has(o.value) && match(o));
  const shownGroups = (sec: string) =>
    resolved
      .filter((g) => (g.section ?? "") === sec)
      .map((g) => {
        const hits = g.members.map((m) => byValue.get(m)!).filter(match);
        const nameHit = !!needle && g.label.toLowerCase().includes(needle);
        return { g, members: hits.length || !nameHit ? hits : g.members.map((m) => byValue.get(m)!) };
      })
      .filter((x) => x.members.length > 0);

  const row = (o: MultiOption, indent = false) => (
    <li key={o.value}>
      <label className={`flex cursor-pointer items-center gap-2 rounded py-1 pr-2 text-sm text-ink hover:bg-surface-2 ${indent ? "pl-7" : "pl-2"}`}>
        <input type="checkbox" checked={sel.has(o.value)} onChange={() => toggle(o.value)} className="h-4 w-4 accent-[var(--color-accent)]" />
        <span className="truncate">{o.label}</span>
        {o.count != null && <span className="ml-auto pl-3 text-xs text-ink-3">{o.count}</span>}
      </label>
    </li>
  );
  const empty = needle && !loose.length && sections.every((s) => shownGroups(s).length === 0);

  return (
    <div className="relative inline-block">
      <button
        ref={btn}
        type="button"
        aria-haspopup="dialog"
        aria-expanded={open}
        aria-controls={open ? id : undefined}
        onClick={() => setOpen((o) => !o)}
        className={`inline-flex items-center gap-1.5 pl-2 pr-1.5 text-xs text-ink-3 ${CONTROL}`}
      >
        <span className="whitespace-nowrap">{label}</span>
        <span className={`max-w-[11rem] truncate text-sm ${values.length ? "font-medium text-accent" : "text-ink"}`}>{multiSummary(values, all, resolved)}</span>
        <ChevronDown aria-hidden className={`h-3.5 w-3.5 transition ${open ? "rotate-180" : ""}`} />
      </button>
      {open && (
        <div
          ref={box}
          id={id}
          role="dialog"
          aria-label={`Filter by ${label.toLowerCase()}`}
          onKeyDown={(e) => {
            if (e.key === "Escape") {
              e.stopPropagation();
              close();
            }
          }}
          className="absolute left-0 top-9 z-30 w-72 rounded-lg border border-line bg-surface-1 shadow-lg"
        >
          {all.length > searchAfter && (
            <div className="border-b border-line p-2">
              <label className="relative block">
                <span className="sr-only">Search {label.toLowerCase()}</span>
                <Search aria-hidden className="pointer-events-none absolute left-2 top-2 h-4 w-4 text-ink-3" />
                <input autoFocus type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder={`Search ${label.toLowerCase()}`} className={`${CONTROL} w-full pl-8 pr-2`} />
              </label>
            </div>
          )}
          <div className="max-h-72 overflow-y-auto p-1">
            {all.length === 0 && <p className="px-2 py-2 text-sm text-ink-3">Nothing to choose from yet.</p>}
            {sections.map((sec) => {
              const gs = shownGroups(sec);
              if (!gs.length) return null;
              return (
                <div key={sec}>
                  {sec && <p className="px-2 pb-0.5 pt-2 text-[11px] font-semibold uppercase tracking-wide text-ink-3">{sec}</p>}
                  <ul>
                    {gs.map(({ g, members }) => {
                      const n = g.members.filter((m) => sel.has(m)).length;
                      const total = g.members.reduce((a, m) => a + (byValue.get(m)?.count ?? 0), 0);
                      return (
                        <li key={g.id}>
                          <label className="flex cursor-pointer items-center gap-2 rounded px-2 py-1 text-sm font-medium text-ink hover:bg-surface-2">
                            <GroupBox checked={n === g.members.length} indeterminate={n > 0 && n < g.members.length} onChange={() => toggleGroup(g)} label={`${g.label}, select all`} />
                            <span className="truncate">{g.label}</span>
                            {total > 0 && <span className="ml-auto pl-3 text-xs font-normal text-ink-3">{total}</span>}
                          </label>
                          <ul>{members.map((o) => row(o, true))}</ul>
                        </li>
                      );
                    })}
                  </ul>
                </div>
              );
            })}
            {loose.length > 0 && (
              <div>
                {resolved.length > 0 && <p className="px-2 pb-0.5 pt-2 text-[11px] font-semibold uppercase tracking-wide text-ink-3">Other</p>}
                <ul>{loose.map((o) => row(o))}</ul>
              </div>
            )}
            {empty && <p className="px-2 py-2 text-sm text-ink-3">No match.</p>}
          </div>
          <div className="flex items-center justify-between border-t border-line p-2">
            <button type="button" onClick={() => onChange([])} disabled={!values.length} className="rounded px-2 py-1 text-sm text-accent hover:underline focus:outline-none focus-visible:ring-2 focus-visible:ring-accent disabled:text-ink-3 disabled:no-underline">
              Clear
            </button>
            <button type="button" onClick={() => close()} className="rounded bg-accent px-3 py-1 text-sm font-medium text-white focus:outline-none focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-1">
              Done
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

/** 32px tick box for a yes / no filter ("Holds sensitive data"). */
export function FilterCheck({ label, checked, onChange }: { label: string; checked: boolean; onChange: (on: boolean) => void }) {
  return (
    <label className={`inline-flex cursor-pointer items-center gap-1.5 px-2 ${CONTROL}`}>
      <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} className="h-4 w-4 accent-[var(--color-accent)]" />
      {label}
    </label>
  );
}

/** Segmented control (All / Open / Fixed ...), 32px high. */
export function Segments<T extends string>({ value, onChange, options, label }: { value: T; onChange: (v: T) => void; options: { value: T; label: string }[]; label: string }) {
  return (
    <div role="group" aria-label={label} className="inline-flex h-8 overflow-hidden rounded border border-line text-sm">
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          aria-pressed={value === o.value}
          onClick={() => onChange(o.value)}
          className={`inline-flex items-center gap-1 px-3 font-medium focus:outline-none focus-visible:ring-2 focus-visible:ring-accent ${value === o.value ? "bg-accent text-white" : "bg-surface-2 text-ink-2 hover:bg-line"}`}
        >
          {value === o.value && <Check aria-hidden className="h-3.5 w-3.5" />}
          {o.label}
        </button>
      ))}
    </div>
  );
}

/**
 * One compact filter row (32px controls) with the result count on the right. Rarely used filters go in
 * `more`, shown under a "More filters" disclosure (`moreActive` = how many of them are set).
 */
export function FilterBar({ children, more, moreActive = 0, count }: { children?: ReactNode; more?: ReactNode; moreActive?: number; count?: ReactNode }) {
  const [open, setOpen] = useState(moreActive > 0);
  const id = useId();
  return (
    <div className="mb-3">
      <div className="flex flex-wrap items-center gap-2">
        {children}
        {more && (
          <button
            type="button"
            aria-expanded={open}
            aria-controls={id}
            onClick={() => setOpen((o) => !o)}
            className={`inline-flex items-center gap-1.5 ${CONTROL} px-2.5 font-medium text-ink-2 hover:bg-line`}
          >
            <SlidersHorizontal aria-hidden className="h-3.5 w-3.5" />
            More filters{moreActive > 0 ? ` (${moreActive})` : ""}
            <ChevronDown aria-hidden className={`h-3.5 w-3.5 transition ${open ? "rotate-180" : ""}`} />
          </button>
        )}
        {count != null && (
          <span className="ml-auto text-sm text-ink-3" aria-live="polite">
            {count}
          </span>
        )}
      </div>
      {more && open && (
        <div id={id} className="mt-2 flex flex-wrap items-center gap-2 rounded-lg border border-line bg-surface-2/40 p-2">
          {more}
        </div>
      )}
    </div>
  );
}
