import { useEffect, useState } from "react";
import { get } from "../api.ts";
import { useStore } from "../store.tsx";
import { ago, clock, plural, span } from "../words.ts";

type Scenario = { id: string; title: string; kind: string; technique: string | null; description: string; source: string; target: string };
type Run = { id: string; scenario: string; title: string; kind: string; start: number; ok: boolean; error?: string; data_source: string | null; score: { hits: (string | number)[]; misses: (string | number)[]; detected: boolean | null; false_alerts: number; by_suricata: number; by_zeek: number } };
type Entry = { n: number; ts: number; kind: string; host: string | null; technique: string | null; data: Record<string, any> };
type Lab = { scenarios: Scenario[]; runs: Run[]; health: Record<string, number | null>; settings: Record<string, any>; ledger: Entry[] };

const EVENT: Record<string, (e: Entry) => string> = {
  canary_seen: (e) => `Test seen: ${e.technique} on ${e.host}, by ${e.data.engines.join(" and ")}`,
  canary_missed: (e) => `Test missed: ${e.technique} on ${e.host}`,
  canary_error: (e) => `Test could not run: ${e.technique} on ${e.host}. ${e.data.error}`,
  ruleset_change: () => "The detection rules changed", sensor_restart: (e) => `${e.data.engine} restarted`,
  gap_start: (e) => `${e.data.engine} went silent. ${e.data.why ?? ""}`, gap_end: (e) => `${e.data.engine} is delivering again`,
  unreadable: (e) => `Naseej could not read ${plural(e.data.count, "record")} from ${e.data.engine}, so an alert may be missing`,
  suppression_added: (e) => `Rule ${e.data.sid} was muted`, suppression_removed: (e) => `A mute ended: ${e.data.why}`,
  fray_gap: (e) => `Variations tried on ${e.host}, ${e.technique}: ${e.data.held} of ${e.data.total} variations caught`,
};

export function LabPlace({ replay }: { replay: boolean }) {
  const { version, start, jobs, now: at } = useStore();
  const [lab, setLab] = useState<Lab | null>(null);
  const [error, setError] = useState("");
  useEffect(() => { get<Lab>("/lab").then((v) => { setLab(v); setError(""); }, (e) => setError(e.message)); }, [version]);
  if (error) return <main><p role="alert">{error}</p></main>;
  if (!lab) return <main><p>Reading the lab.</p></main>;
  const busy = jobs.some((j) => j.state === "running" && j.kind === "sim"), now = at ?? Date.now() / 1000;
  const group = (kind: string, title: string) => (
    <section><h2>{title}</h2>
      <table className="runs"><thead><tr><th scope="col">Attack</th><th scope="col">Last run</th><th scope="col">Result</th><th scope="col"><span className="sr">Action</span></th></tr></thead>
        <tbody>{lab.scenarios.filter((s) => s.kind === kind).map((s) => {
          const r = lab.runs.find((x) => x.scenario === s.id);
          const [first, ...rest] = s.description.split(/(?<=\.)\s+/);
          return <tr key={s.id}><th scope="row">{s.title}<p className="quiet">{first}</p>
              <details className="more"><summary>Show details</summary>
                {rest.length > 0 && <p>{rest.join(" ")}</p>}
                <p>From <span className="keep">{s.source}</span> to <span className="keep">{s.target}</span></p>
                {r?.ok && <p>Alerts from: Suricata {r.score.by_suricata}, Zeek {r.score.by_zeek}</p>}
                {r?.data_source && <p>Data: {r.data_source}</p>}
              </details></th>
            <td>{!r ? "never" : r.start > now ? `at ${clock(r.start)}` : ago(now - r.start)}</td><td>{r ? <Result r={r} /> : "Not run yet"}</td>
            <td>{!replay && <button className="plain" disabled={busy} aria-label={`Run ${s.title.toLowerCase()}`} onClick={() => start("/sim", { scenario: s.id })}>Run</button>}</td></tr>;
        })}</tbody></table></section>);
  const sensor = (ts: number | null) => !ts ? "no test packet yet"
    : now - ts < 3 * lab.settings.heartbeat_every ? `working, last test packet ${ago(now - ts)}` : `no recent test packet, last one ${ago(now - ts)}`;
  return (
    <main className="lab-place">
      <p className="intro">Run harmless practice attacks and check that the sensors work.</p>
      <h1>Attack Lab</h1>
      <section><h2>Sensors</h2>
        {Object.keys(lab.health).length ? <ul>{Object.entries(lab.health).map(([k, ts]) => <li key={k}>{k === "zeek" ? "Zeek" : "Suricata"}: {sensor(ts)}</li>)}</ul> : <p>No live sensor in a replay.</p>}
        <details className="more"><summary>Show details</summary>
          <p className="quiet">Protection lasts {span(lab.settings.proof_ttl)}. A test waits {span(lab.settings.canary_timeout)} for its alert. A test packet is sent every {span(lab.settings.heartbeat_every)}.</p></details></section>
      <p>Every attack here is harmless and stays inside 10.77.0.0/24. Anything aimed elsewhere is refused.</p>
      {group("attack", "Attacks")}{group("benign", "Harmless traffic that looks odd")}
      <details className="more"><summary>Show details</summary>
        <section><h2>History</h2>
          <ol className="ledger">{[...lab.ledger].filter((e) => EVENT[e.kind]).reverse().slice(0, 40).map((e) => <li key={e.n}><time>{clock(e.ts, true)}</time> {EVENT[e.kind](e)}</li>)}</ol></section></details>
    </main>);
}

function Result({ r }: { r: Run }) {
  if (!r.ok) return <>The command failed. {r.error}</>;
  return <>{r.kind === "attack" ? (r.score.detected ? "Caught" : "Missed") : plural(r.score.false_alerts, "false alert")}</>;
}
