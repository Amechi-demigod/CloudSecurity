import type { FilterChip } from "../components/table/FilterChips";

export interface MultiOption {
  value: string;
  label: string;
  /** How many rows it matches, when known. */
  count?: number;
}

export interface MultiGroup {
  id: string;
  label: string;
  /** Heading it is listed under (groups with the same section are listed together). */
  section?: string;
  /** Every value the group stands for; only those present in the options are used. */
  values: string[];
}

/** A group narrowed to the options that exist, with at least two members (a group of one is just the option). */
export interface ResolvedGroup extends MultiGroup {
  /** Members present in the options. */
  members: string[];
}

export function resolveGroups(groups: MultiGroup[] | undefined, options: { value: string }[]): ResolvedGroup[] {
  const have = new Set(options.map((o) => o.value));
  return (groups ?? []).map((g) => ({ ...g, members: g.values.filter((v) => have.has(v)) })).filter((g) => g.members.length >= 2);
}

/** The groups whose available members are all ticked. */
export function fullGroups(values: string[], groups: ResolvedGroup[]): ResolvedGroup[] {
  const sel = new Set(values);
  return groups.filter((g) => g.members.every((m) => sel.has(m)));
}

/** What the button says: "All", the one label, a group name with its size, or "N selected". */
export function multiSummary(values: string[], options: MultiOption[], groups: ResolvedGroup[] = []): string {
  if (values.length === 0) return "All";
  if (values.length === 1) return options.find((o) => o.value === values[0])?.label ?? values[0];
  const only = fullGroups(values, groups).find((g) => g.members.length === values.length);
  return only ? `${only.label} (${only.members.length})` : `${values.length} selected`;
}

/**
 * Chips of a multi-select filter: one removable chip per ticked value; when every available member of a group
 * is ticked they collapse into one chip, "Type: Databases (SQL, PostgreSQL ...)".
 */
export function multiChips({ label, values, options, labelOf, groups, onChange }: { label: string; values: string[]; options: { value: string }[]; labelOf: (v: string) => string; groups?: MultiGroup[]; onChange: (v: string[]) => void }): FilterChip[] {
  const out: FilterChip[] = [];
  let rest = values;
  for (const g of fullGroups(values, resolveGroups(groups, options))) {
    const mine = rest.filter((v) => g.values.includes(v));
    rest = rest.filter((v) => !mine.includes(v));
    out.push({ label, value: `${g.label} (${mine.map(labelOf).join(", ")})`, onRemove: () => onChange(values.filter((v) => !mine.includes(v))) });
  }
  for (const v of rest) out.push({ label, value: labelOf(v), onRemove: () => onChange(values.filter((x) => x !== v)) });
  return out;
}

/** Pages that show the "From the dashboard" banner. */
const LIST_PAGES = ["/exposure", "/inventory", "/findings", "/vulnerabilities", "/threats", "/attack-paths", "/devices"];

/** A list link from a dashboard tile: "/path?type=a" becomes "/path?type=a&from=dashboard&fromLabel=Tile label". Other links stay as they are. */
export function fromDashboard(to: string, label: string): string {
  const [path, query = ""] = to.split("?");
  if (!label || !LIST_PAGES.includes(path)) return to;
  const p = new URLSearchParams(query);
  p.set("from", "dashboard");
  p.set("fromLabel", label);
  return `${path}?${p.toString()}`;
}
