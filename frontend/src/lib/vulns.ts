import type { Vulnerability, VulnConfidence } from "../api";

export const SOURCE_LABEL: Record<string, string> = {
  nvd: "NVD (CPE)",
  osv: "OSV.dev",
  eol: "End of life (endoflife.date)",
  external: "Attack surface scan",
  simulated: "Demo data",
};

export function cveUrl(v: Pick<Vulnerability, "cve_id" | "evidence">): string {
  const url = v.evidence && typeof v.evidence.url === "string" ? v.evidence.url : null;
  if (url && /^https:\/\/(nvd\.nist\.gov|osv\.dev|endoflife\.date)\//.test(url)) return url;
  return v.cve_id.startsWith("CVE-") ? `https://nvd.nist.gov/vuln/detail/${v.cve_id}` : `https://osv.dev/vulnerability/${v.cve_id}`;
}

/** "How sure are we?": the label and tone of each confidence (green, amber, grey). */
export const CONFIDENCE_LABEL: Record<VulnConfidence, string> = { confirmed: "Confirmed", banner: "From banner", inferred: "Inferred" };
export const CONFIDENCE_TONE: Record<VulnConfidence, "good" | "medium" | "neutral"> = { confirmed: "good", banner: "medium", inferred: "neutral" };

/** Services whose Linux packages vendors patch without changing the version the service announces. */
const BACKPORTED = /openssh|openssl|apache|httpd|nginx|php|postfix|exim|dovecot|proftpd|vsftpd|bind|mysql|mariadb|samba/i;

/** The line under the confidence pill: how the version was learned. */
export function confidenceNote(v: Pick<Vulnerability, "confidence" | "source" | "package" | "device_id" | "asset_type">): string {
  switch (v.confidence ?? "confirmed") {
    case "banner":
      return BACKPORTED.test(v.package) ? "May already be patched by your Linux vendor" : "Version announced by the server";
    case "inferred":
      return "Matched on product name only";
    default:
      if (v.device_id) return v.source === "osv" ? "Package read by agent" : "Installed app read by agent";
      if (v.source === "osv") return "Package read by agent";
      if (v.source === "nvd") return "Firmware version read from the device";
      return "Read from cloud account";
  }
}
