# Executive report

A short report (two to three pages) that a CEO or director can read in five minutes: a plain-language view of the
whole environment, with no jargon. It is shown on screen (**Compliance & reports > Executive report**), downloadable
as a PDF, and can be emailed on a schedule to administrators and to named people who have no console account.

The page has a **Summary / Full** switch. Summary is the report described below. [Full](#full-version) is a detailed,
evidence-backed report of roughly 12 to 22 A4 pages, generated automatically from the same data.

## Contents

- [What it contains](#what-it-contains)
- [Full version](#full-version)
- [Periods and trends](#periods-and-trends)
- [Recipients](#recipients)
- [Schedules](#schedules)
- [Security model](#security-model)
- [API reference](#api-reference)
- [Configuration](#configuration)
- [Limitations](#limitations)

## What it contains

Sections appear only for the modules the organisation has (`app/modules.py`); a module that was not bought is simply
absent. Every number is explained in a sentence.

| # | Section | Needs module |
|---|---------|--------------|
| 1 | Headline: "Your overall risk is 58 out of 100 (moderate; lower is better), 6 points better than last month." Without the cloud module the headline counts serious problems instead of a score. | any |
| 2 | Top 5 risks to act on, each with why it matters and who should act. Candidates: known-exploited software flaws, critical flaws, routes an attacker could follow, top cloud issues, device protection problems, internet weaknesses, reputation findings. Ranked by severity; at most two per area so the list stays varied. | cloud, vulnerabilities, endpoints, external |
| 3 | What improved / got worse: items fixed vs new, critical counts, compared with the same measures one period earlier. | cloud, vulnerabilities, endpoints |
| 4 | Coverage: cloud accounts connected, devices reporting vs not seen, domains monitored. | cloud, endpoints, external |
| 5 | Compliance at a glance: automated score and coverage per framework, with the standard disclaimer (evidence, not certification). | cloud, endpoints or vulnerabilities |
| 6 | Internet exposure and reputation: weaknesses by severity and the reputation grade (A to F) per domain, from the reputation tables ([REPUTATION.md](REPUTATION.md)). | external |
| 7 | Overdue fixes: open vulnerabilities past their fix-by date ([VULNERABILITIES.md](VULNERABILITIES.md), `services/vuln_sla.py`). | vulnerabilities |
| 8 | Recommended next steps: three bullets chosen by simple rules from the data (overdue fixes first, then the biggest critical risk, serious internet weaknesses, poorly graded domains, devices not reporting, unconnected cloud accounts, the weakest framework), padded with general advice. No AI. | any |

Footer of every page: organisation name, period covered, generated date, page number and the Sentrigis name. The
cover line carries the organisation name. There is never MSP branding (MSPs are hidden from clients,
[MSP.md](MSP.md)). The code is `app/executive/data.py` (assembly), `pdf.py` (rendering, built on the dependency-free
writer of the compliance report, `app/compliance/pdf.py`) and `delivery.py` (scheduling and email).

## Full version

`GET /api/reports/executive?version=full` (data) and `GET /api/reports/executive/pdf?version=full` (PDF). Any console
user (viewer, analyst, admin) can view and download it, with the same rate limit as the Summary; the download is audited
with the version (`exec_report_downloaded`, `version: full`). The Summary is unchanged and keeps its own PDF writer
(`app/executive/pdf.py`). Code: `app/reports/` (`base.py` registry and context, `themes.py` one function per theme,
`build.py` assembly, `render.py` and `templates/` for HTML and PDF). The same engine (renderer, page shell, fonts, owner
and since-last rules) also builds the [compliance PDF](COMPLIANCE.md#pdf-report) (`compliance.py`) and the
[Overview PDF](DASHBOARDS.md#overview-pdf) (`overview.py`, `svg.py`).

**Pages.** Cover, Executive summary (risk score and its change with the reason, four headline numbers, the position in
plain words), What Sentrigis can see (inventory, how deeply each area is checked, blind spots named), Findings at a glance
(the funnel from all open findings to the shortlist, every theme with owner and movement), one page per theme, Fix plan
(every action of every theme by urgency and owner, may span pages), Since the last report, and Method, sources and limits.
Every page has a header (organisation, period) and a footer (Confidential, generation time, report id, page X / Y); every
theme page ends with its sources and their as-of times. There is never MSP branding.

**Rendering.** HTML (Jinja2, autoescaped: asset names, titles and domains from the data are always escaped) to PDF with
WeasyPrint, in the Full report only. The page layout is CSS paged media (`templates/report.css`), the font is Figtree
(SIL Open Font License, vendored with its licence in `app/reports/fonts/`) with DejaVu Sans as the fallback, and page
references such as "Fix plan, page 14" are computed by the PDF engine, so they are exact. WeasyPrint needs the system
libraries Pango, HarfBuzz and fontconfig: the backend image installs them in its runtime stage (amd64 and arm64). The
root file system stays read-only: the font cache goes to `/tmp` (`XDG_CACHE_HOME`). Without the libraries the Full PDF
answers `503` (and a scheduled Full send fails with a clear message); the on-screen data is not affected.

### Themes

Themes are chosen by fixed rules, the same way every time, **without AI**. A theme appears only when the data finds it
and only for the modules the organisation has (`app/modules.py`). Each is one function registered with `@theme(...)` in
`app/reports/themes.py`; to add one, write another function. Everything is read through the tenant-scoped session. A
finding can count toward more than one theme. Themes are ordered critical, high, medium and numbered T1, T2, ...

| Theme | Rule | Severity | Modules |
|-------|------|----------|---------|
| Servers one step from takeover | An internet-facing server (VM, scale set, EC2, GCE) with remote login or a database port (SSH, RDP, FTP, Telnet, WinRM, SMB, SQL Server, MySQL, PostgreSQL, Redis, MongoDB, Oracle) open to any address **and** a flaw on the CISA KEV list or with EPSS above 50% **and** an operating system or runtime past end of support (an end-of-life vulnerability row, the OS of the linked agent device, installed runtimes, the OS of a sensor host). All three on the same server. | critical | cloud, vulnerabilities |
| Exploited flaws on internet-facing systems (the shortlist) | Open flaws with KEV or EPSS above 50%, on an internet-facing system, with a fixed version. Grouped by the **update** that fixes them (package and fixed version), so "N updates close all M"; fix-by dates and overdue counts come from `services/vuln_sla.py`. Exploited flaws with no fix yet are mentioned, not listed. | high | vulnerabilities |
| Storage anyone can read | Open findings AZ-STG-001, AWS-S3-001, GCP-GCS-001 (public blob or bucket). Judged by access settings only; a name can hint ("names suggest ID documents") but files are never opened. | critical | cloud |
| Databases reachable from the internet | Open findings for a public endpoint or an open firewall (AZ-SQL-001/003, AZ-PG-001, AZ-MYSQL-001, AZ-COSMOS-001, AZ-REDIS-003, AZ-SQLMI-001, AWS-RDS-001, GCP-SQL-001/002). A rule allowing every address (0.0.0.0 to 255.255.255.255) is called out and makes the theme critical. | high, critical with an allow-all rule | cloud |
| Too many people can change everything; keys never rotate | Open findings for full-rights users, roles, identities and subscription Owners, root or console accounts without MFA, and access keys older than 90 days (AWS-IAM-001/002/004/005/006/007, AZ-ID-001, AZ-SUB-001, GCP-IAM-001/002/003/005). | high, critical if a finding is | cloud |
| Software past end of support | Runtimes and database engines past end of life (cloud findings and end-of-life vulnerability rows), network firmware past vendor support (NET-FW-001), and operating systems and runtimes found on computers and servers by the agent. Dates come from the bundled endoflife.date tables in `app/engine/eol.py` (runtimes, and new in this release, operating systems). | high | any of cloud, vulnerabilities, endpoints, assets |
| Laptops a thief could read | Workstations whose agent reports disk encryption off or no protection running (the issue codes of `services/devices.py`). | high | endpoints |
| Old encryption accepted | Internet-scan findings for SSLv3, TLS 1.0 / 1.1 and weak ciphers, and cloud settings that allow plain HTTP or TLS below 1.2. | medium | cloud and / or external |
| Email domain can be spoofed | Monitored domains with no SPF, SPF that allows every sender, or no or monitor-only DMARC (reputation findings). | medium | external |
| Tools that open hidden doors | Installed-software names that match one constant list in `themes.py` (`HIDDEN_DOOR_TOOLS`): ngrok, cloudflared, frp, chisel, Nmap, Masscan, Netcat, PsExec, Mimikatz, Cobalt Strike, Metasploit; AnyDesk and TeamViewer on servers only. Worded "found installed", never "malicious". | high, medium if only remote-control tools | endpoints |

Not claimed anywhere: Sentrigis does not read the contents of storage, look for secrets on disks, validate exploits or
scan for malware, and the report never says whether a control (such as a WAF) would stop an attack.

Not built, because the data does not support it honestly: the **clutter figure** ("findings on software installed but not
running, such as old kernels": the agent reports installed packages, not which kernel or package is unused, and the runtime
"in use" flag is only set by the Linux sensor, so most findings would be miscounted) and **key vault secret expiry** (no
rule exists for it). Both can be added as soon as the data exists.

### Owner

Each theme page shows **Owner**, taken from what the data model holds for the affected items, in this order: a resource
tag (`owner`, `team`, `owner_team`, `owned_by`, `business_owner`, `department`, `squad`; case-insensitive), the resource
group, the device group of a computer, or the person an IT asset is assigned to (Assets & identity; for computers this
comes first). The most common owner is shown ("Infrastructure +2 more" when several), with where it came from. When none
exists the owner is **Unassigned**: it is never guessed. Fix-plan actions carry the owner of their theme and the page counts
actions per owner.

### Since the last report

The comparison point is the daily dashboard snapshot one period earlier, the same one the Summary uses for its trends.
When none exists every theme says **No earlier report to compare with yet**. When it exists: an item first seen after the
period started is **new**, the rest are **unchanged**, and **fixed** is the number resolved during the period, counted from
the resolved dates of the findings, flaws, scan findings and reputation findings the theme is built from. For laptops the
agent's check-in history gives the previous period's count. Where the data keeps no history (installed tools, for example)
the theme says "Not tracked for this theme yet". "Last" is unchanged plus fixed. The page also lists the oldest open critical
and high items with their owner, and accepted risks that expired recently (`risk_overrides`).

### Limits and guards

At most 8 evidence rows per theme page, 5 on the takeover page which also carries a diagram (the page says "N more in the console"), at most 40 actions in the fix plan, at most
30 pages in the PDF, at most 2 PDFs rendered at once (a third waits up to 45 seconds). A Full PDF larger than
`COMPLIANCE_REPORT_MAX_BYTES` is not emailed. While rendering, only files under `app/reports` can be loaded (no network).

### Schedules

Each subscription has a **version** (`summary`, the default, or `full`). The administrator chooses it per schedule
(`POST` and `PATCH /subscriptions`, field `version`, shown as the Version control in the console) and whichever is chosen
is attached for every recipient on that schedule, with the file name `executive-report-full-YYYYMMDD.pdf`. Existing
schedules keep sending the Summary (migration `0045_exec_report_version`). Recipients with no console account therefore
receive the Full report too when an administrator selects it; the Full report names servers, addresses and accounts, so
choose it only for people who should see them.

## Periods and trends

`period` is `daily`, `weekly`, `monthly` or `quarterly`, covering the last 1, 7, 30 or 90 days. Trends reuse the daily
dashboard snapshots ([DASHBOARDS.md](DASHBOARDS.md)): the comparison point is the snapshot taken one period earlier
(2 days of tolerance). When none exists the report says the comparison is not available yet instead of inventing one;
it fills in as history builds up. "Fixed" and "new" counts come straight from the findings and vulnerabilities
(resolved or first seen inside the period).

## Recipients

* **Administrators** (console users with the admin role): each can opt in per report. They are resolved at send time,
  so someone who is later demoted or removed stops receiving it.
* **Named people with no console account** (CEO, directors): name, email, optional job title. Each email carries a
  personal **unsubscribe link**: a signed token (HMAC with `SESSION_SECRET`) naming one recipient of one organisation.
  Opening the link only shows a confirmation button (mail scanners that prefetch links change nothing); pressing it
  switches that person off for that report. The link grants nothing else: it creates no session, cannot reach an
  administrator recipient, and a token for another organisation finds nothing.

Emails are validated (no control characters, one address each). At most 25 recipients per report and 10 reports
per organisation. Each recipient gets their own email: a short summary (headline and three biggest risks) with the PDF
attached; administrators also get a link to the page in the console.

## Schedules

An organisation can have several subscriptions, each with a name, frequency, enabled switch and recipient list.

| Frequency | `day` | Sent |
|-----------|-------|------|
| daily | unused | every day at `hour` UTC |
| weekly | 0 (Monday) to 6 | that weekday |
| monthly | 1 to 28 | that day of the month |
| quarterly | 1 to 28 | that day in January, April, July and October |

The leader-elected worker (`ExecReportWorker`, like the compliance report worker) checks every five minutes and sends
what is due; a missed slot is sent once on the next tick, never repeated per missed period. The report period matches
the frequency. Each send records the outcome (`last_status`: `sent`, `partial` or `failed`, and the reason). A PDF
larger than `COMPLIANCE_REPORT_MAX_BYTES` is not sent.

## Security model

The report is sensitive.

* Only organisation **admins** manage subscriptions, recipients and "Send now". Viewers and analysts can read the
  on-screen report and download the PDF (they can already see the underlying data in the console).
* Recipient list changes (`exec_report_recipient_added` / `_removed`), subscription changes, sends
  (`exec_report_sent` / `exec_report_failed`), downloads (`exec_report_downloaded`) and unsubscribes
  (`exec_report_unsubscribed`) are audit-logged.
* PDF downloads are limited to 10 per 10 minutes per user; "Send now" to 5 per hour per organisation; the public
  unsubscribe endpoint to 30 per 10 minutes per IP.
* Everything is read through the tenant-scoped session: one organisation's report never contains another's data, and
  another organisation's subscription or recipient ids answer 404. An administrator of another organisation cannot be
  added as a recipient.
* MSP staff working inside a client manage that client's reports like any admin (same role mapping, stand-in
  identity); their audit rows name the real person and are hidden from the client ([MSP.md](MSP.md)).
* Emails need a platform mail server (`PLATFORM_SMTP_*` or `PLATFORM_ACS_*`, [NOTIFICATIONS.md](NOTIFICATIONS.md));
  without one a send fails with a clear message. Unsubscribe links need `PUBLIC_BASE_URL`; without it external
  recipients get no link.

## API reference

All under `/api/reports/executive`. Session-authenticated except the unsubscribe pair.

| Method and path | Role | Purpose |
|-----------------|------|---------|
| `GET ?period=&version=` | viewer | The report as JSON (the console renders it); `version` is `summary` (default) or `full` |
| `GET /pdf?period=&version=` | viewer | PDF download (audited with the version, rate-limited); `503` when the Full PDF engine is missing |
| `GET /subscriptions` | admin | Subscriptions with recipients, the organisation's admins, limits, `mail_configured` |
| `POST /subscriptions` | admin | `{name, frequency, day, hour, enabled, version}` |
| `PATCH /subscriptions/{id}` | admin | Any of those fields |
| `DELETE /subscriptions/{id}` | admin | Delete with its recipients |
| `POST /subscriptions/{id}/recipients` | admin | `{kind: "admin", user_id}` or `{kind: "external", name, email, job_title?}` |
| `DELETE /subscriptions/{id}/recipients/{rid}` | admin | Remove a recipient |
| `POST /subscriptions/{id}/send` | admin | Send now (rate-limited) |
| `GET /unsubscribe?token=` | public | Confirmation page (changes nothing) |
| `POST /unsubscribe?token=` | public | Unsubscribe that recipient |

## Configuration

| Variable | Default | Meaning |
|----------|---------|---------|
| `EXECUTIVE_REPORT_WORKER_ENABLED` | true | Run the scheduled-report thread in this process |
| `PUBLIC_BASE_URL` | empty | Base of the links in emails (console page and unsubscribe) |
| `SESSION_SECRET` | none | Signs unsubscribe tokens (required in production) |
| `COMPLIANCE_REPORT_MAX_BYTES` | 8 MiB | Largest PDF that is emailed |

## Limitations

* Compliance numbers are the automated score and coverage only; the section always repeats that it is evidence, not
  certification.
* The report covers the whole organisation; it has no per-account or per-group scope.
* Known-exploited flaws use the 14-day rule, not the exact catalogue due date.
* The Full report's page count shown in the console is an estimate; the PDF has the exact numbers.
* Rankings are simple rules, not a model; the wording of a finding comes from the rule that raised it.
