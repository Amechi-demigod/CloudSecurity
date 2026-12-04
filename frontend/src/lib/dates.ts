/** Calendar-day helpers for end dates ("until 7 Mar 2027"): plain yyyy-mm-dd strings, the browser's own calendar. */

export const isoDay = (d: Date) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;

export function addDays(n: number, from: Date = new Date()): string {
  const d = new Date(from.getFullYear(), from.getMonth(), from.getDate() + n);
  return isoDay(d);
}

export function addMonths(n: number, from: Date = new Date()): string {
  return isoDay(new Date(from.getFullYear(), from.getMonth() + n, from.getDate()));
}

/** "7 Mar 2027" from a yyyy-mm-dd string (or an ISO timestamp). */
export function fmtDay(iso: string): string {
  const d = /^\d{4}-\d{2}-\d{2}$/.test(iso) ? new Date(`${iso}T00:00:00`) : new Date(iso);
  return d.toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" });
}
