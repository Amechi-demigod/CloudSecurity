# Accepted risks and severity changes (with an end date)

A team can decide to live with a finding for a while (**accept the risk**) or rate it differently (**change its
severity**, for example High to Low because a firewall rule limits who can reach it). Both are *overrides* and both end on
a date: there is no open-ended acceptance anywhere.

Code: `app/services/risk_overrides.py` (create, extend, end, the periodic job, emails), `app/engine/overrides.py` (how the
scanners and the matcher re-apply an active override), `app/api/risk_overrides.py`, table `risk_overrides`.

## Rules

* `until` is required, must be in the future and at most 365 days ahead (the console offers 30 days, 90 days, 6 months or
  a picked date).
* `reason` is required (at most 1000 characters). It is shown in reports and the audit log.
* `kind` is `accept` or `severity` (with `new_severity`). `scope` is `this` (this host and port, or this device) or `all`
  (the same check on every host, or the same CVE everywhere in the organisation).
* One active override per finding. Extend it or end it first.
* Roles: analysts and admins create, extend and end; viewers read.

## Effect

* **Accepted**: external findings and vulnerabilities get status `accepted`. It stays listed, is not counted as open (every
  open count filters on `status = open`) and sends no alert. Re-seen by a scan or a re-match it stays accepted. If the
  scan no longer sees it, it resolves as usual.
* **Severity change**: the new severity replaces the scanner's everywhere (lists, counts, fix-by dates, alerts, risk and
  priority); the original is kept in `original_severity` and shown as "High → Low". A vulnerability's risk score uses the
  middle of the new severity's CVSS band (`engine/overrides.SEVERITY_CVSS`); the CVSS itself is never changed.
* **PCI (attack surface)**: pass / fail uses the CVSS score and "accepted risk still counts" (`app/external/rules.py`), so
  neither changes the result. The report lists an accepted risk in Part 3a as an exception with its reason, the person
  and the end date.

## Ending

`RiskOverrideWorker` (leader-elected, hourly, `RISK_OVERRIDE_WORKER_ENABLED`) ends every override whose `until` is today or
earlier: the finding reopens with its original severity (an alert is sent as for a new finding), an audit entry
`risk_override_expired` is written and the person who created it gets an email through the platform mailer. A week before,
a reminder email (`reminder_sent_at`; none when it was set less than a week ahead). **Extend** sets a new date on the same
override (audit `risk_override_extended`, reminder re-armed); **End now** ends it (`risk_override_ended`). Re-opening an
accepted external finding by hand ends its acceptance (for a scope `all` acceptance, for every finding it covered).

## API

| | |
|---|---|
| `POST /api/external/findings/{id}/accept-risk` | `{kind, new_severity?, scope?, reason, until}` (replaces the old reason-only body) |
| `POST /api/vulnerabilities/{id}/override` | the same body |
| `GET /api/risk-overrides?view=active\|ending\|ended&area=external\|vulnerability` | `{counts: {active, ending, ended}, items}`; `ending` = ends within 14 days |
| `POST /api/risk-overrides/{id}/extend` | `{until}` |
| `POST /api/risk-overrides/{id}/end` | |

Console: **Handle this finding** dialog on attack-surface findings and on vulnerability rows / the CVE page, and
Settings > **Accepted risks** (`/settings/risk-overrides`).

## Migration 0044

Accepted external findings had no end date. The migration gives each one an override ending 90 days after the migration
ran, with the finding's note as the reason ("Accepted before end dates were required" when it had none) and the person who
accepted it as the creator, so nothing stays accepted for ever. They get the reminder a week before like any other.
