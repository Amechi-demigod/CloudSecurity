/**
 * Scan windows are stored as UTC hours. The console shows and edits them in one time zone: there is no organisation
 * time zone setting yet, so it is Africa/Lagos (UTC+1, no daylight saving time), labelled "Lagos time".
 */
export const SCAN_ZONE = { label: "Lagos", offsetHours: 1 } as const;

const mod24 = (h: number) => ((h % 24) + 24) % 24;
export const utcToZone = (h: number) => mod24(h + SCAN_ZONE.offsetHours);
export const zoneToUtc = (h: number) => mod24(h - SCAN_ZONE.offsetHours);
const hh = (h: number) => `${String(h).padStart(2, "0")}:00`;

/** "01:00 – 05:00" (zone time) or "Any time" for a stored UTC window. */
export function fmtWindow(start: number | null, end: number | null): string {
  if (start == null || end == null || start === end) return "Any time";
  return `${hh(utcToZone(start))} – ${hh(utcToZone(end))}`;
}
