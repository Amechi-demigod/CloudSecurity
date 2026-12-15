# Compliance reports

**Compliance** (top of the console navigation) shows how the platform's own
checks line up with common security frameworks: per framework, which controls
the automated evidence passes, fails or only partly covers, which have nothing
to evaluate, and which need manual evidence. It exports CSV and PDF and can
email the PDF on a schedule.

> **Evidence to support an assessment, not an audit opinion.** The platform
> never certifies anything. A score only summarises the controls it can check
> automatically; every framework has controls (policies, people, physical
> security, supplier management...) that need manual evidence, and an auditor
> decides whether a control is met.

## Contents

- [Frameworks](#frameworks)
- [How the mapping works](#how-the-mapping-works)
- [Checks](#checks)
- [Scoring](#scoring)
- [Scope filters](#scope-filters)
- [Trend](#trend)
- [Exports](#exports)
- [PDF report](#pdf-report)
- [Scheduled reports](#scheduled-reports)
- [Security model](#security-model)
- [API reference](#api-reference)
- [Configuration](#configuration)
- [Adding a framework](#adding-a-framework)
- [Limitations](#limitations)

## Frameworks

| File | Framework | Controls | With automated evidence |
|---|---|---|---|
| `cis.json` | CIS Benchmarks: Microsoft Azure, AWS and Google Cloud foundations, AKS / EKS / GKE (the recommendations the cloud rules check), plus CIS Critical Security Controls v8 endpoint and identity safeguards | 83 | 83 |
| `iso27001-2022.json` | ISO/IEC 27001:2022 Annex A | 93 | 25 |
| `soc2-2017.json` | SOC 2, 2017 Trust Services Criteria, common criteria (Security) | 33 | 8 |
| `nist-csf-2.0.json` | NIST Cybersecurity Framework 2.0 (subcategories) | 106 | 17 |
| `pci-dss-4.0.json` | PCI DSS v4.0 (requirements at two levels, e.g. 8.4) | 63 | 22 |

Files live in `backend/app/compliance/frameworks/`. Data protection laws
(NDPA, GDPR...) are not in v1: they are mostly organisational, and can be added
as data files ([Adding a framework](#adding-a-framework)).

**Copyright.** CIS, ISO/IEC, PCI SSC and AICPA texts are copyrighted. The files
hold only control identifiers and our **own short paraphrased titles**, never
the publisher's control text; refer to the publisher for the requirement
itself. NIST CSF is a public-domain US government work (titles are still short
summaries).

**CIS numbering.** The CIS cloud controls are the recommendations the posture
rules are tagged with (`compliance` on each rule in `backend/app/engine/posture*.py`);
their numbers follow the benchmark versions the rules were written against and
can differ in other benchmark versions. Tags like `CIS Azure 4.3.x` stand for
several recommendations of one section and are always "partial".

## How the mapping works

```
framework file ─ group ─ control {id, title, checks, coverage, note}
                                     │
                                     ├─ "cloud:AWS-IAM-001"        a check id
                                     └─ "@encryption-in-transit"   a named check set (checksets.json)
```

* A control lists the checks that provide **automated evidence** for it, either
  directly or through a named **check set** (`checksets.json`, e.g.
  `@public-network-exposure`), and how much of the control they cover:
  * `full`: the checks are the control (only CIS benchmark recommendations that
    one rule checks exactly),
  * `partial`: the checks cover a technical part of the control; the rest needs
    manual evidence. Every ISO, SOC 2, NIST and PCI control is at most partial.
* A control without checks is **manual** ("not assessed automatically").
* The mapping is deliberately conservative: a control gets checks only where
  the platform's checks genuinely evidence it. For example ISO A.8.15 Logging
  uses the cloud audit-logging rules; A.5.24 Incident management planning has
  no automated evidence.
* Each file has a `mapping_version`; increase it when the mapping changes so
  scores before and after are not compared blindly (the trend points carry it).
* `tests/test_compliance.py` checks that every referenced check and check set
  exists, every cloud posture rule belongs to at least one check set, the CIS
  file matches the rules' CIS tags, and no non-CIS control claims full coverage.

## Checks

| Id | Evidence | Pass / fail | No data when |
|---|---|---|---|
| `cloud:<rule id>` | A cloud posture rule (Azure, AWS, GCP) | Fails while the rule has an open finding; otherwise passes | No resource of the rule's type in scope |
| `endpoint:disk_encryption`, `firewall`, `antivirus`, `screen_lock`, `sip`, `gatekeeper`, `secure_boot` | Endpoint agent posture checks | Fails on active devices reporting the check as failed | No active device reports the check (e.g. SIP without macOS devices) |
| `endpoint:linux_security_updates`, `linux_auto_updates`, `ssh_root_login`, `ssh_password_login`, `admin_accounts`, `endpoint_protection`, `mandatory_access_control`, `audit_logging`, `time_sync` | Linux server agent posture checks (agent 1.7.0+, [DEVICE_MANAGEMENT.md](DEVICE_MANAGEMENT.md#linux-servers)); they feed the endpoint-hardening, endpoint-malware and vulnerability-management check sets, ISO 27001 A.8.15 / A.8.17 and PCI DSS 10.2 / 10.6 | Fails on active Linux servers reporting the check as failed (Info results, e.g. root login by key only or no firewall on a cloud VM, are not evaluated) | No active device reports the check |
| `endpoint:av_signatures`, `os_updates`, `checkin` | Signature age, pending OS updates past the grace period, no check-in for a week | Same device issues as the Devices page | No active device |
| `vuln:kev` | Open CISA known-exploited vulnerabilities | Fails while any is open | No vulnerability data and no device in scope |
| `vuln:critical_sla`, `vuln:high_sla` | Critical / high vulnerabilities open longer than `DASHBOARD_SLA_CRITICAL_DAYS` / `DASHBOARD_SLA_HIGH_DAYS` | | |
| `directory:<issue type>` | Directory discovery issues (no agent, stale / disabled accounts, privileged admins at risk, Intune compliance...; [DIRECTORY_DISCOVERY.md](DIRECTORY_DISCOVERY.md#discovery-issues)) | Fails while the issue is open | No synced directory that can report the issue (e.g. Intune issues need an Entra ID source) |
| `inventory:cloud_scan` | A successful cloud scan within 7 days | | No scan yet |
| `inventory:directory_sync` | Every enabled directory synced successfully within 3 days | | No directory |

Suppressed posture findings (accepted risk) do not fail a check. Each failing
check lists up to 25 failing objects with links (finding, device, discovery
issue) and a link to the full filtered list.

## Scoring

Per control, from its coverage and its checks' status:

| Status | Meaning |
|---|---|
| **Fail** | At least one mapped check fails |
| **Pass** | Coverage `full` and every mapped check passes |
| **Partial** | Nothing fails and at least one check passes, but the coverage is partial or some checks have no data: the automated part passes, the rest needs manual evidence |
| **No data** | Checks are mapped but none has anything to evaluate in scope |
| **Manual** | No automated check: not assessed automatically |

* **Score** = (pass + partial) / (pass + partial + fail): the share of
  automatically assessed controls without failing evidence. "n/a" when nothing
  is assessed.
* **Automated coverage** = (pass + partial + fail) / all controls.

Code: `backend/app/compliance/scoring.py` (pure, unit-tested),
`checks.py` (evaluation), `service.py` (posture, snapshots, CSV).

## Scope filters

A report covers the whole organisation, or one **cloud account** (Azure
subscription, AWS account, GCP project), or one **device group**:

* cloud account: cloud checks, vulnerabilities on that account's workloads and
  the cloud scan check; endpoint and directory checks are *out of scope* (they
  count as no data);
* device group: endpoint checks and the group's device vulnerabilities; cloud
  and directory checks are out of scope.

## Trend

The daily snapshot job (the one behind the dashboards' "vs previous period",
leader-elected) also stores each framework's summary per organisation, for the
whole organisation, each cloud account and each device group
(`compliance_snapshots`). The first read of a scope on a day writes it lazily.
The trend chart shows the score and automated coverage for the last 90 days.

## Exports

* **Export CSV**: one row per control and check (control, paraphrased title,
  status, coverage, check, check status, failing / evaluated counts), with the
  disclaimer and scope on the first lines. Spreadsheet formulas are neutralised.
* **Download PDF**: the server-generated report (the same one scheduled emails attach), built by the
  report engine shared with the Executive report. See [PDF report](#pdf-report).

Exports are audited (`compliance_report_exported`). PDF exports are limited to
10 per user per 10 minutes.

## PDF report

`GET /api/compliance/report.pdf?frameworks=cis,iso27001-2022[&account=|&device_group=][&period=weekly|monthly|quarterly]`
and the scheduled emails build the PDF with the report engine of the Full executive report
(`backend/app/reports/`: HTML templates rendered by WeasyPrint, Figtree fonts, the same page header, footer and
colours; data assembly in `reports/compliance.py`). The old control-table writer is no longer used for it.
Without WeasyPrint's system libraries (pango) the download answers 503 and a scheduled send records "the PDF
engine is not available on this server".

Pages, in order:

1. **Cover**: organisation, framework(s), scope (whole organisation, one cloud account or one device group),
   period, data-as-of time and report ID (`SG-CR-<date>-<org>`).
2. **Summary by framework**: score now; the score at the last report and the change (see below); passed, passed
   also needing a document from you, failed, not tested (no data) and manual-only counts ("Passed automatically" means every mapped check passes and the mapping covers the whole control, which only some CIS controls do; the others reach "Passed, also needs a document from you", which counts as passed in the score); a score line over time once
   two daily snapshots exist.
3. Per framework, **failed controls** grouped by cause: by the Executive report's theme when one of the failed
   checks belongs to one (storage anyone can read, databases reachable from the internet, too many people can
   change everything, software past end of support, ...), otherwise by the framework's own control family. Each
   control shows its ID and short title, why it failed (the failed checks in one sentence each), the affected
   systems by name, the owner, the fix-by date and what changed since the last report.
4. Per framework, **evidence**: one compact row per tested control (result, number of checks, failures, the first
   check titles), then one line per control that could not be tested (no data) and the manual-only controls by ID.
   Then, once for the whole report, the **check register** (every check once with its result and source; checks that
   name a problem read "Found on 3 of 12" / "Not found (4 checked)", checks named as a good state read "Pass" /
   "Failed") and a small **sources table** with the "as of" date of each source.
5. **Accepted risks and exceptions**: active acceptances (and severity changes) with who set them, the reason and
   the end date; ones that ended by expiry in the last 90 days are listed and flagged **Expired**.
6. **Fix plan**: one step per failed check (the same check often fails controls in several frameworks), ordered:
   overdue, due within 14 days, due later, no date held; then by how many controls the fix closes. Each step names
   the systems, the owner, the fix-by date and the controls it closes.
7. **Method, sources and limits**: how results are worked out, the words used, the sources with as-of dates, the
   frameworks and mapping versions with their notices, and the limits ("automated evidence, not a certification").

Rules the report follows:

* **Score at the last report.** The comparison point is the stored daily compliance snapshot one period earlier
  (7, 30 or 90 days, `period`; scheduled reports use their own frequency) for the same framework and scope, within
  2 days. With none, the report says "First report for this framework"; if the control mapping version changed in
  between it says the scores are not comparable. Snapshots exist for the whole organisation, so a report scoped to
  one cloud account or device group starts as a first report. Nothing is estimated.
* **Per control "since last report".** Snapshots hold totals, not controls, so this uses each failing item's own
  first-seen date against the start of the period ("+3 new", "none new"). It reads "No earlier report to compare
  with yet" without a comparison snapshot, and "Not tracked for this control yet" for checks whose items carry no
  first-seen date (device settings, inventory freshness).
* **Fix-by date.** The earliest date among the control's items (said as "oldest of N" when several fail).
  Cloud findings and software flaws: the fixed rule in `services/vuln_sla.py` (critical 7 days, high 14, medium 30, low 90;
  known exploited 14 days) from the first-seen date. Device settings: disk encryption off 14 days, host firewall off 14,
  screen lock off 30, antivirus signatures out of date 30, from the time Sentrigis **first recorded** the failure
  (`devices.issue_since`, set at the check-in that first reports it and cleared when the check passes; failures that
  already existed at the upgrade start their clock at the first check-in after it, so the date can be later than when the
  failure began). The deadlines are the `DEVICE_FIX_DAYS_*` settings (below). Checks with no rule yet (OS updates grace,
  devices silent for a week, Secure Boot, antivirus real-time off, Linux hardening, directory and inventory checks)
  show "Not dated".
* **Owner** follows the Executive report: a tag (owner, team, ...), the resource group, the device group or the
  assigned person; "Unassigned" when none exists. For a control with more than 25 failing items it is taken from the
  first 25 listed.
* Counts of zero are never printed as clauses; singular and plural are handled (`1 of 1 resource`, `2 of 14 devices`).

## Scheduled reports

Admins schedule reports under **Compliance → Scheduled reports**: name,
frameworks, weekly (day of week) or monthly (day 1-28), hour (UTC) and
recipients. Up to 10 schedules per organisation, 20 recipients each.

* **Recipients must be active members of the organisation.** A report lists
  the organisation's weaknesses, so it is not sent to arbitrary addresses;
  invite an auditor as a viewer first. A member who is deactivated later is
  skipped (noted in the schedule's last result).
* Sent by the platform's transactional mailer (`PLATFORM_SMTP_*` or
  `PLATFORM_ACS_*`, see [MULTI_TENANCY.md](MULTI_TENANCY.md#email-for-invitations)),
  branded with `BRAND_NAME`, with the PDF attached and a link to the console
  when `PUBLIC_BASE_URL` is set. Without a mail server the schedule records
  "failed: no platform mail server configured".
* A leader-elected worker checks every 5 minutes; a slot missed while the
  server was down is sent once, then the next slot is computed (no backlog).
* **Send now** (admin) sends immediately without moving the schedule; limited
  to 5 per organisation per hour.
* A PDF over `COMPLIANCE_REPORT_MAX_BYTES` is not sent (narrow the report).
* Weekly schedules compare with one week earlier, monthly ones with one month earlier.

## Security model

* **RBAC:** viewers (and above) see posture, trend and schedules and export
  CSV / PDF; only admins create, edit, delete and send schedules and list
  possible recipients.
* **Tenancy:** both tables use `TenantMixin`; every query runs in the
  session's organisation; another organisation's schedule id answers 404; the
  worker processes each organisation in its own scoped session.
* **Audit:** `compliance_schedule_created / updated / deleted`,
  `compliance_report_sent / failed` (trigger, frameworks, recipient count,
  size, errors), `compliance_report_exported` (format, frameworks, scope).
* **Caps:** at most 25 failing objects per check in the API and 5 in the PDF,
  10 schedules per organisation, 20 recipients, PDF size cap, rate limits above.

## API reference

Session-authenticated, under `/api/compliance`:

| Method | Path | Role |
|---|---|---|
| GET | `/frameworks?account=&device_group=` (summary of every framework, scope options) | viewer |
| GET | `/frameworks/{id}?account=&device_group=` (controls, status, checks, failing objects) | viewer |
| GET | `/frameworks/{id}/trend?days=90` | viewer |
| GET | `/frameworks/{id}/export.csv` | viewer |
| GET | `/report.pdf?frameworks=cis,iso27001-2022&period=monthly` (503 without the PDF engine) | viewer |
| GET | `/schedules` | viewer |
| GET | `/recipients` (active members) | admin |
| POST | `/schedules` `{name, frameworks, frequency, day, hour, recipients, enabled, account?, device_group?}` | admin |
| PATCH / DELETE | `/schedules/{id}` | admin |
| POST | `/schedules/{id}/send` | admin |

## Configuration

| Variable | Default | |
|---|---|---|
| `COMPLIANCE_REPORT_MAX_BYTES` | 8388608 | largest PDF emailed (256 KiB - 20 MiB) |
| `COMPLIANCE_REPORT_WORKER_ENABLED` | true | internal (tests) |
| `DASHBOARD_SLA_CRITICAL_DAYS` / `DASHBOARD_SLA_HIGH_DAYS` | 7 / 30 | SLA of the `vuln:*_sla` checks |
| `DEVICE_FIX_DAYS_DISK_ENCRYPTION` / `_FIREWALL` / `_SCREEN_LOCK` / `_AV_SIGNATURES` | 14 / 14 / 30 / 30 | Fix-by deadline in days of a failing device setting in the PDF report (more than 0, at most 3650) |

## Adding a framework

1. Add `backend/app/compliance/frameworks/<id>.json` (the `id` equals the file
   name): `name`, `short_name`, `version`, `mapping_version`, `publisher`,
   `notice` (copyright / scope note) and `groups` of `controls`
   (`{"id", "title"}` plus, only where the evidence is genuine, `"checks"` and
   `"coverage": "partial"`; an optional `"note"`). Use your own short titles.
2. Reuse check sets from `checksets.json` where they fit; add a set when
   several controls share the same evidence.
3. Run `pytest tests/test_compliance.py` (unknown checks fail loudly) and add
   the expected control count to `EXPECTED_CONTROLS`.
4. Files are shown after the v1 frameworks (`catalog.ORDER` sets the order).

New checks (a new posture rule, endpoint check or issue type) appear in
`checks.registry()` automatically for rules; endpoint, vulnerability,
directory and inventory checks are listed in `checks.py`. A new posture rule
must be added to a check set (the test enforces it).

## Limitations

* No evidence upload or manual attestation yet: manual controls stay "manual".
* The platform does not know which systems are in a PCI cardholder data
  environment or an ISO scope: automated evidence covers everything in the
  report's scope.
* Endpoint checks cover enrolled devices only; machines without an agent show
  up through the directory `not_managed` check when a directory is connected.
* MFA evidence covers AWS console users (cloud rules); identity-provider MFA
  policies (Entra ID conditional access, Google 2SV) are not read yet.
* SOC 2 availability, confidentiality, processing integrity and privacy
  categories are not included (Security / common criteria only).
