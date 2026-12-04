import { Info } from "lucide-react";
import { useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import type { Vulnerability, VulnConfidence } from "../api";
import { CONFIDENCE_LABEL, CONFIDENCE_TONE, confidenceNote } from "../lib/vulns";
import { Pill } from "./ui";

/** Confidence pill with the line under it saying how the version was learned (Vulnerabilities table). */
export function ConfidenceCell({ v }: { v: Pick<Vulnerability, "confidence" | "source" | "package" | "device_id" | "asset_type"> }) {
  const c: VulnConfidence = v.confidence ?? "confirmed";
  return (
    <div className="min-w-0">
      <Pill tone={CONFIDENCE_TONE[c]}>{CONFIDENCE_LABEL[c]}</Pill>
      <span className="mt-0.5 block truncate text-xs text-ink-3" title={confidenceNote(v)}>
        {confidenceNote(v)}
      </span>
    </div>
  );
}

/** Just the pill (detail pages). */
export function ConfidencePill({ confidence }: { confidence: VulnConfidence }) {
  return <Pill tone={CONFIDENCE_TONE[confidence]}>{CONFIDENCE_LABEL[confidence]}</Pill>;
}

/** (i) button beside the Confidence filter: a small card explaining the three labels. Click to open, Esc or a click elsewhere closes it. */
export function ConfidenceInfo() {
  const id = useId();
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLSpanElement>(null);
  const card = useRef<HTMLDivElement>(null);
  const [flip, setFlip] = useState(false); // false: the card's right edge is the button's (opens leftwards)
  // Keep the card inside the window: open leftwards from the button, or rightwards when there is no room on the left.
  useLayoutEffect(() => {
    if (!open || !box.current || !card.current) return;
    const b = box.current.getBoundingClientRect();
    const w = card.current.offsetWidth;
    setFlip(b.right - w < 8 && b.left + w <= window.innerWidth - 8);
  }, [open]);
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    const onDown = (e: MouseEvent) => box.current && !box.current.contains(e.target as Node) && setOpen(false);
    document.addEventListener("keydown", onKey);
    document.addEventListener("mousedown", onDown);
    return () => {
      document.removeEventListener("keydown", onKey);
      document.removeEventListener("mousedown", onDown);
    };
  }, [open]);
  return (
    <span ref={box} className="relative inline-flex">
      <button
        type="button"
        aria-label="How sure are we?"
        aria-expanded={open}
        aria-controls={open ? id : undefined}
        onClick={() => setOpen((o) => !o)}
        className="flex h-8 w-8 items-center justify-center rounded text-ink-3 transition hover:text-ink focus:outline-none focus-visible:ring-2 focus-visible:ring-accent"
      >
        <Info aria-hidden className="h-4 w-4" />
      </button>
      {open && (
        <div id={id} role="dialog" aria-label="How sure are we?" ref={card} className={`absolute ${flip ? "left-0" : "right-0"} top-full z-30 mt-1.5 w-[320px] max-w-[calc(100vw-1rem)] rounded-lg border border-line bg-surface-1 p-3 text-left text-sm shadow-xl`}>
          <h3 className="mb-2 text-sm font-semibold text-ink">How sure are we?</h3>
          <dl className="space-y-2">
            <div>
              <dt><Pill tone="good">Confirmed</Pill></dt>
              <dd className="mt-1 text-xs text-ink-2">We read the exact installed version from the device or cloud account.</dd>
            </div>
            <div>
              <dt><Pill tone="medium">From banner</Pill></dt>
              <dd className="mt-1 text-xs text-ink-2">The version came from what the service announces on the network. Linux vendors often fix flaws without changing that number, so check the package before acting.</dd>
            </div>
            <div>
              <dt><Pill>Inferred</Pill></dt>
              <dd className="mt-1 text-xs text-ink-2">We matched the product name but could not read its version.</dd>
            </div>
          </dl>
          <Link to="/devices/enrollment" className="mt-3 block text-xs font-medium text-accent hover:underline" onClick={() => setOpen(false)}>
            Install the agent to confirm these
          </Link>
        </div>
      )}
    </span>
  );
}
