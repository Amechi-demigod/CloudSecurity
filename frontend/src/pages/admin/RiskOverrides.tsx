import { useState } from "react";
import { Link } from "react-router-dom";
import { useAuth } from "../../auth/context";
import { Button, Card, Empty, ErrorNote, FilterSelect, Modal, NameCell, PageHeader, Pill, PillRow, Segments, Table } from "../../components/ui";
import { riskOverridesApi, type OverrideView, type RiskOverride } from "../../externalApi";
import { addDays, fmtDay } from "../../lib/dates";
import { errMsg, inputCls } from "../../lib/externalUi";
import { useApi } from "../../lib/useApi";
import { useUrlState } from "../../lib/useUrlState";

const cap = (s: string) => s[0].toUpperCase() + s.slice(1);
const AREA_LABEL = { external: "Attack surface", vulnerability: "Vulnerabilities" } as const;

/** "in 12 days" / "tomorrow" / "today" for an end date. */
const inDays = (n: number) => (n <= 0 ? "today" : n === 1 ? "tomorrow" : `in ${n} days`);

function ExtendDialog({ ov, onClose, onDone }: { ov: RiskOverride; onClose: () => void; onDone: () => void }) {
  const [until, setUntil] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  async function save() {
    setBusy(true);
    setErr(null);
    try {
      await riskOverridesApi.extend(ov.id, until);
      onDone();
      onClose();
    } catch (e) {
      setErr(errMsg(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <Modal open onClose={onClose} title="Extend the end date">
      <div className="space-y-3 text-sm">
        <p className="text-ink-2">{ov.title} ({ov.where}) now ends on {fmtDay(ov.until)}. Choose a new end date, at most a year from today.</p>
        <label className="block">
          <span className="mb-1 block font-medium text-ink-2">New end date</span>
          <input type="date" className={`${inputCls} max-w-[11rem]`} min={addDays(1)} max={addDays(365)} value={until} onChange={(e) => setUntil(e.target.value)} />
        </label>
        <ErrorNote error={err} />
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" disabled={busy || !until} onClick={() => void save()}>Extend</Button>
        </div>
      </div>
    </Modal>
  );
}

/** Settings > Accepted risks and overrides: what the team accepted or rated differently, each with its end date. */
export default function RiskOverrides() {
  const analyst = useAuth().can("analyst");
  const [view, setView] = useUrlState("view", "active");
  const [area, setArea] = useUrlState("area");
  const current = (["active", "ending", "ended"].includes(view) ? view : "active") as OverrideView;
  const { data, error, reload } = useApi(() => riskOverridesApi.list(current, area || undefined), [current, area]);
  const [extending, setExtending] = useState<RiskOverride | null>(null);
  const [ending, setEnding] = useState<RiskOverride | null>(null);
  const [actionErr, setActionErr] = useState<string | null>(null);
  const counts = data?.counts;

  async function endNow(ov: RiskOverride) {
    setActionErr(null);
    try {
      await riskOverridesApi.end(ov.id);
      setEnding(null);
      reload();
    } catch (e) {
      setActionErr(errMsg(e));
    }
  }

  const head = [
    { label: "Finding", w: 220 },
    { label: "Where", w: 120 },
    { label: "Change", w: 110 },
    { label: "Reason", w: 190 },
    { label: "By", w: 140 },
    { label: current === "ended" ? "Ended" : "Until", w: 120 },
    ...(analyst && current !== "ended" ? [{ label: "Actions", w: 130, srOnly: true }] : []),
  ];

  return (
    <div className="mx-auto max-w-[1100px]">
      <PageHeader title="Accepted risks and overrides" subtitle="Findings your team decided to live with for a while, or rated differently. Each one ends on a date." />
      <ErrorNote error={error ?? actionErr} />
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <Segments
          label="Show"
          value={current}
          onChange={setView}
          options={[
            { value: "active", label: `Active · ${counts?.active ?? 0}` },
            { value: "ending", label: `Ending in 14 days · ${counts?.ending ?? 0}` },
            { value: "ended", label: `Ended · ${counts?.ended ?? 0}` },
          ]}
        />
        <FilterSelect label="Area" value={area} onChange={setArea} options={[{ value: "", label: "All" }, { value: "external", label: "Attack surface" }, { value: "vulnerability", label: "Vulnerabilities" }]} />
      </div>
      <Card>
        <Table tableId="risk-overrides" head={head} rowCount={data?.items.length ?? 0} noun="accepted risks" pageSize={50} loading={!data && !error}
          empty={<Empty title={current === "ended" ? "Nothing has ended yet" : "Nothing here"}>Accept a risk or change a severity from a finding, and it is listed here with its end date.</Empty>}>
          {(data?.items ?? []).map((o) => (
            <tr key={o.id} className="hover:bg-surface-2">
              <td className="px-3 py-2">
                {o.finding_id ? (
                  <Link to={`/attack-surface/findings/${o.finding_id}`} className="block"><NameCell name={o.title} sub={AREA_LABEL[o.area]} /></Link>
                ) : o.cve_id ? (
                  <Link to={`/vulnerabilities/${encodeURIComponent(o.cve_id)}`} className="block"><NameCell name={o.title} sub={AREA_LABEL[o.area]} /></Link>
                ) : (
                  <NameCell name={o.title} sub={AREA_LABEL[o.area]} />
                )}
              </td>
              <td className="px-3 py-2"><span className="line-clamp-2 text-sm" title={o.where}>{o.where}</span></td>
              <td className="px-3 py-2">
                <PillRow>
                  {o.kind === "accept" ? <Pill tone="info">Accepted</Pill> : <Pill>{`${cap(o.from_severity ?? "")} → ${cap(o.new_severity ?? "")}`}</Pill>}
                </PillRow>
              </td>
              <td className="px-3 py-2"><span className="line-clamp-2 text-sm" title={o.reason}>{o.reason}</span></td>
              <td className="px-3 py-2"><NameCell name={o.created_by} sub={fmtDay(o.created_at)} /></td>
              <td className="px-3 py-2">
                {current === "ended" ? (
                  <NameCell name={fmtDay(o.ended_at ?? o.until)} sub={o.end_reason === "expired" ? "Ended by its date" : `Ended by ${o.ended_by ?? "someone"}`} />
                ) : (
                  <div className="min-w-0">
                    <span className="block font-semibold text-ink">{fmtDay(o.until)}</span>
                    <span className={`block text-xs ${o.ending_soon ? "text-sev-medium" : "text-ink-3"}`}>{inDays(o.days_left)}</span>
                  </div>
                )}
              </td>
              {analyst && current !== "ended" && (
                <td className="whitespace-nowrap px-3 py-2 text-right">
                  <span className="inline-flex items-center gap-1.5 text-sm">
                    <button type="button" className="text-accent hover:underline" onClick={() => setExtending(o)}>Extend</button>
                    <span aria-hidden className="text-ink-3">·</span>
                    <button type="button" className="text-accent hover:underline" onClick={() => setEnding(o)}>End now</button>
                  </span>
                </td>
              )}
            </tr>
          ))}
        </Table>
      </Card>
      <p className="mt-3 text-xs text-ink-3">When an end date passes, the finding reopens with its original severity and the person who accepted it gets an email. Everything here is in the audit log.</p>
      {extending && <ExtendDialog ov={extending} onClose={() => setExtending(null)} onDone={reload} />}
      {ending && (
        <Modal open onClose={() => setEnding(null)} title="End now?">
          <p className="text-sm text-ink-2">{ending.title} ({ending.where}) goes back to how the scanner rated it{ending.kind === "accept" ? " and counts as open again" : ""}.</p>
          <div className="mt-4 flex justify-end gap-2">
            <Button onClick={() => setEnding(null)}>Cancel</Button>
            <Button variant="danger" onClick={() => void endNow(ending)}>End now</Button>
          </div>
        </Modal>
      )}
    </div>
  );
}
