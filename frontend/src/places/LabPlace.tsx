import { Activity, ArrowUpFromLine, Check, ChevronDown, CircleAlert, Download, FileSearch, FolderSync, Globe, History, KeyRound,
  LockKeyhole, Network, Play, Radar, Radio, RadioTower, Search } from "lucide-react";
import { useEffect, useState } from "react";
import { get } from "../api.ts";
import { useStore } from "../store.tsx";
import { ago, clock, plural, span } from "../words.ts";

type Scenario = { id: string; title: string; kind: string; technique: string | null; description: string; source: string; target: string };
type Run = { id: string; scenario: string; title: string; kind: string; start: number; ok: boolean; alerts: string[]; error?: string; data_source: string | null; score: { hits: (string | number)[]; misses: (string | number)[]; detected: boolean | null; false_alerts: number; by_suricata: number; by_zeek: number } };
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

/** Zeek keeps quiet for an hour after it reported a pair of machines, so a beacon that is repeated too soon is missed by design. */
function repeated(runs: Run[], last?: Run): { expected: boolean; text: string } | null {
  if (last?.scenario !== "beacon" || !last.ok || last.score.detected !== false) return null;
  const caught = runs.find((r) => r.scenario === "beacon" && r.score.detected && r.start < last.start && last.start - r.start < 86400);
  if (!caught) return null;
  const expected = last.start - caught.start < 3600;
  return { expected, text: `The Zeek rule reports the same pair of machines only once an hour. It caught this beacon at ${clock(caught.start)}, ${span(last.start - caught.start)} before this run. ${
    expected ? "So this repeat was missed by design." : "That is more than an hour, so the limit does not explain this miss."}` };
}

const category = { attack: "Attacks", benign: "Normal traffic" };
const symbols: Record<string, typeof Activity> = {
  T1046: Radar, T1110: KeyRound, T1190: Globe, "T1071.001": Radio, "T1071.004": Network,
  T1105: Download, "T1021.002": FolderSync, "T1048.003": ArrowUpFromLine,
};

export function LabPlace({ replay }: { replay: boolean }) {
  const { version, start, jobs, data, live, openWhy } = useStore();
  const [lab, setLab] = useState<Lab | null>(null);
  const [kind, setKind] = useState<keyof typeof category>("attack");
  const [query, setQuery] = useState("");
  const [error, setError] = useState("");
  const [sending, setSending] = useState<string>();
  const [more, setMore] = useState(false);

  useEffect(() => {
    let current = true;
    const read = () => get<Lab>("/lab").then((v) => {
      if (current) { setLab(v); setError(""); }
    }, (e) => { if (current) setError(e.message); });
    read();
    const timer = replay ? undefined : setInterval(read, 20000);
    return () => { current = false; clearInterval(timer); };
  }, [version, replay]);
  if (error) return <main id="main"><p role="alert">{error}</p></main>;
  if (!lab) return <main id="main"><p role="status">Reading the lab…</p></main>;

  const running = jobs.find((j) => j.state === "running" && j.kind === "sim");
  const busy = !!running || !!sending;
  const search = query.trim().toLowerCase();
  const scenarios = lab.scenarios.filter((s) => s.kind === kind &&
    [s.title, s.technique, s.source, s.target].some((field) => field?.toLowerCase().includes(search)));
  const log = lab.ledger.filter((e) => EVENT[e.kind] && (!replay || e.ts <= (data?.now ?? 0))).reverse().slice(0, 40);
  const run = async (scenario: Scenario) => {
    if (busy || replay || !live) return;
    setSending(scenario.id);
    await start("/sim", { scenario: scenario.id });
    setSending(undefined);
  };

  return <main id="main" className="lab-place">
    <div className="lab-head">
      <div>
        <p className="intro"><LockKeyhole size={15} />Isolated network <code>10.77.0.0/24</code></p>
        <h1>Attack Lab</h1>
        <p className="quiet">{replay ? "Recorded runs, read-only. Results cover the full recording. New runs are possible only in the live lab."
          : "Choose a practice scenario and run it to see what the sensors detect."}</p>
      </div>
    </div>
    <div className="lab-grid">
      <section className="scenarios glass" aria-label="Practice scenarios">
        <div className="lab-controls">
          <div className="views" role="group" aria-label="Scenario type">
            {(Object.keys(category) as (keyof typeof category)[]).map((k) => (
              <button key={k} className="plain" aria-pressed={kind === k} onClick={() => { setKind(k); setQuery(""); }}>
                {category[k]} <span>{lab.scenarios.filter((s) => s.kind === k).length}</span>
              </button>
            ))}
          </div>
          <label className="search"><Search size={16} /><input aria-label="Search scenarios" type="search" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search scenarios or ID" /></label>
        </div>
        {kind === "benign" && <p className="quiet explanation">These everyday activities can look suspicious. Check whether they trigger false alerts.</p>}
        {!scenarios.length && <div className="empty" role="status">No matching scenarios. {query && <button className="link" onClick={() => setQuery("")}>Clear search</button>}</div>}
        <ul className="scenarios-list">{scenarios.map((s) => {
          const last = lab.runs.find((r) => r.scenario === s.id);
          const active = sending === s.id || running?.title.toLowerCase() === `running ${s.title.toLowerCase()}`;
          const again = repeated(lab.runs, last);
          const Symbol = symbols[s.technique ?? ""] ?? Activity;
          return <li key={s.id}>
            <Symbol className="scenario-icon" />
            <details>
              <summary><strong>{s.title}</strong>{s.technique && <code>{s.technique}</code>}<ChevronDown size={15} /></summary>
              <p>{s.description}</p>
              <p className="quiet">From {s.source} to {s.target}</p>
              {last?.ok && <p>Alerts from Suricata {last.score.by_suricata} · Zeek {last.score.by_zeek}</p>}
              {last?.data_source && <p className="quiet">Source · {last.data_source}</p>}
              {last?.error && <p className="loss">{last.error}</p>}
            </details>
            <div className="outcome">
              {active ? <span className="running">Running…</span> : last ? <>
                <Result r={last} expected={again?.expected} />
                {replay && <span className="demo">Recorded</span>}
                <time>{replay ? clock(last.start, true) : ago(Date.now() / 1000 - last.start)}</time>
              </> : <span className="quiet">{replay ? "No recording" : "Not run yet"}</span>}
              {!active && last && last.alerts.length > 0 && <button className="link lab-evidence" aria-label={`Inspect evidence: ${s.title}`} onClick={() => openWhy(last.alerts[0])}><FileSearch size={14} /> Inspect evidence</button>}
            </div>
            {!replay && <button className="plain run" disabled={busy || !live} aria-label={`Run ${s.title.toLowerCase()}`} onClick={() => run(s)}><Play />Run</button>}
            {!active && again && <p className="lab-why">{again.text}</p>}
          </li>;
        })}</ul>
      </section>
      <aside className="lab-side">
        <section className="glass">
          <h2><RadioTower />Sensors</h2>
          {replay ? <p className="quiet">Live sensor readings are unavailable in replay.</p> :
            <ul>{Object.entries(lab.health).map(([key, ts]) => {
              const age = ts ? Date.now() / 1000 - ts : null;
              const off = data?.down.includes(key);
              const recent = age != null && age < 3 * lab.settings.heartbeat_every;
              return <li key={key} className="sensor">
                <strong>{key === "zeek" ? "Zeek" : "Suricata"}</strong>
                <span className={off ? "loss" : recent && live ? "good" : "quiet"}>
                  {!live ? "Disconnected" : off ? "Sensor off" : recent ? "Receiving" : "Waiting"}
                </span>
                <p className="quiet">{age == null ? "No test packet yet" : `Last test packet ${ago(age)}`}</p>
              </li>;
            })}</ul>}
          <details className="more"><summary>Test timing</summary>
            <p>Checks expire after {span(lab.settings.proof_ttl)}. Each test waits up to {span(lab.settings.canary_timeout)} for its alert. Sensor heartbeats are sent every {span(lab.settings.heartbeat_every)}.</p>
          </details>
        </section>
        <section className="glass">
          <h2><History />Recent activity</h2>
          {!log.length && <p className="quiet">No events yet.</p>}
          <ol className="ledger">{log.slice(0, more ? 40 : 4).map((e) => <li key={e.n}><time>{clock(e.ts, true)}</time>{EVENT[e.kind](e)}</li>)}</ol>
          {log.length > 4 && <button className="link" aria-expanded={more} onClick={() => setMore(!more)}>{more ? "Show less" : "Show more"}</button>}
        </section>
      </aside>
    </div>
  </main>;
}

function Result({ r, expected }: { r: Run; expected?: boolean }) {
  if (!r.ok) return <span className="loss">Run failed</span>;
  if (r.kind === "attack" && r.score.detected == null) return <span className="quiet">No verdict</span>;
  if (expected) return <span className="quiet">Missed, as expected</span>;
  const good = r.kind === "attack" ? r.score.detected : !r.score.false_alerts;
  return <span className={good ? "good" : "loss"}>{good ? <Check size={15} /> : <CircleAlert size={15} />}
    {r.kind === "attack" ? (good ? "Caught" : "Missed") : plural(r.score.false_alerts, "false alert")}
  </span>;
}
