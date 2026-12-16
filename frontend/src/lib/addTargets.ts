import type { ExtTarget } from "../externalApi";

/** What the Add step says about one line of the textarea. */
export type EntryKind = "domain" | "subdomain" | "ip" | "range" | "existing" | "invalid";

export interface Entry {
  raw: string;
  value: string;
  kind: EntryKind;
  /** Plain words under the value. */
  note: string;
  /** Inline validation error (kind "invalid"). */
  error?: string;
  /** For a subdomain: the domain that covers it. */
  parent?: string;
}

const DOMAIN_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/;

export const DOMAIN_NOTE = "you'll prove it's yours with one DNS record";
export const IP_NOTE = "a Sentrigis administrator approves it after you confirm you may scan it";

/** Split what was typed or pasted: one per line, or separated by commas, semicolons or spaces. */
export function splitEntries(text: string): string[] {
  return text.split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean);
}

function normalise(raw: string): string {
  let v = raw.trim().toLowerCase();
  if (/^https?:\/\//.test(v)) v = v.replace(/^https?:\/\//, "").split(/[/?#]/)[0];
  return v.replace(/\.$/, "");
}

/** An address the scanner can never reach from the internet (the server checks too; this is the early, friendly answer). */
function privateReason(o: number[]): string | null {
  const [a, b] = o;
  if (a === 10 || a === 127 || a === 0 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31) || (a === 169 && b === 254) || a >= 224 || (a === 100 && b >= 64 && b <= 127)) {
    return "This is a private or reserved address. Only public internet addresses can be scanned.";
  }
  return null;
}

/** Is `name` the domain `parent` or below it? */
export const isUnder = (name: string, parent: string) => name === parent || name.endsWith(`.${parent}`);

/**
 * Classify the typed list. A name below another domain in the list, or below a domain already verified, is a subdomain:
 * nothing to add, since scanning the domain covers it. `max` is the organisation's target limit.
 */
export function classifyEntries(text: string, existing: ExtTarget[], max: number): Entry[] {
  const seen = new Set<string>();
  const out: Entry[] = [];
  const have = new Set(existing.map((t) => t.value));
  const verified = existing.filter((t) => t.kind === "domain" && t.verified).map((t) => t.value);
  const parsed: { raw: string; value: string; domain: boolean; ip: boolean; range: boolean; error?: string }[] = [];
  for (const raw of splitEntries(text)) {
    const value = normalise(raw);
    const m = IPV4_RE.exec(value);
    if (m) {
      const oct = [m[1], m[2], m[3], m[4]].map(Number);
      const bits = m[5] === undefined ? 32 : Number(m[5]);
      let error: string | undefined;
      if (oct.some((n) => n > 255)) error = "Not a valid IP address.";
      else if (bits > 32) error = "Not a valid range.";
      else if (bits < 24) error = "Ranges larger than a /24 (256 addresses) are not allowed. Add smaller ranges.";
      else error = privateReason(oct) ?? undefined;
      parsed.push({ raw, value, domain: false, ip: true, range: bits < 32, error });
    } else if (value.includes(":")) {
      parsed.push({ raw, value, domain: false, ip: false, range: false, error: "Only IPv4 addresses are supported." });
    } else if (DOMAIN_RE.test(value)) {
      parsed.push({ raw, value, domain: true, ip: false, range: false });
    } else {
      parsed.push({ raw, value, domain: false, ip: false, range: false, error: "Not a valid domain name or IP address." });
    }
  }
  const listDomains = parsed.filter((p) => p.domain).map((p) => p.value);
  let room = Math.max(0, max - existing.length);
  for (const p of parsed) {
    if (p.error) {
      out.push({ raw: p.raw, value: p.value, kind: "invalid", note: "", error: p.error });
      continue;
    }
    if (seen.has(p.value)) {
      out.push({ raw: p.raw, value: p.value, kind: "invalid", note: "", error: "Listed twice." });
      continue;
    }
    seen.add(p.value);
    if (have.has(p.value)) {
      out.push({ raw: p.raw, value: p.value, kind: "existing", note: "Already added" });
      continue;
    }
    if (p.domain) {
      const parent = [...listDomains, ...verified].filter((d) => d !== p.value && isUnder(p.value, d)).sort((a, b) => a.length - b.length)[0];
      if (parent) {
        out.push({ raw: p.raw, value: p.value, kind: "subdomain", note: `Covered by ${parent}, nothing extra to do`, parent });
        continue;
      }
    }
    if (room <= 0) {
      out.push({ raw: p.raw, value: p.value, kind: "invalid", note: "", error: `Limit reached: an organisation can have at most ${max} domains and IPs.` });
      continue;
    }
    room -= 1;
    out.push(p.domain
      ? { raw: p.raw, value: p.value, kind: "domain", note: DOMAIN_NOTE }
      : { raw: p.raw, value: p.value, kind: p.range ? "range" : "ip", note: p.range ? `IP range · ${IP_NOTE}` : `IP address · ${IP_NOTE}` });
  }
  return out;
}

const n = (c: number, one: string, many = `${one}s`) => `${c} ${c === 1 ? one : many}`;

/** "3 items · 1 domain to verify, 1 IP to approve". */
export function summarise(entries: Entry[]): string {
  const valid = entries.filter((e) => e.kind !== "invalid");
  if (valid.length === 0) return "";
  const domains = entries.filter((e) => e.kind === "domain").length;
  const ips = entries.filter((e) => e.kind === "ip" || e.kind === "range").length;
  const parts = [domains ? `${n(domains, "domain")} to verify` : "", ips ? `${n(ips, "IP")} to approve` : ""].filter(Boolean);
  return `${n(valid.length, "item")}${parts.length ? ` · ${parts.join(", ")}` : ""}`;
}

/** The entries that become targets. */
export const addable = (entries: Entry[]) => entries.filter((e) => e.kind === "domain" || e.kind === "ip" || e.kind === "range");

// ----------------------------------------------------------------------------- the status of a target, in words
/** Seconds until the next automatic check, counted down from when the row arrived. */
const seenAt = new WeakMap<ExtTarget, number>();
export function secondsToNextCheck(t: ExtTarget, now: number): number | null {
  if (t.check_state !== "checking" || !t.next_check_at) return null;
  if (!seenAt.has(t)) seenAt.set(t, now);
  const left = (new Date(t.next_check_at).getTime() - new Date(t.server_time).getTime()) / 1000 - (now - (seenAt.get(t) as number)) / 1000;
  return Math.max(0, Math.round(left));
}

export const clock = (iso: string) => new Date(iso).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });

/** The line under "Checking for your DNS record" in the Domains & IPs list. */
export function checkingLine(t: ExtTarget, now: number): string {
  const s = secondsToNextCheck(t, now);
  const what = {
    not_found: "Not found yet",
    wrong_code: "A different Sentrigis code was found",
    no_answer: "DNS didn't answer",
    wrong_name: "Record added under the wrong name",
  }[t.last_check_reason ?? "not_found"] ?? "Not found yet";
  return `${what} · ${s === null ? "checking soon" : `next check in ${s} s`} · see the record to add`;
}

/** The domains the panel should show a record for: waiting for proof and still being checked or stopped. */
export const needsProof = (t: ExtTarget) => t.kind === "domain" && !t.verified;
