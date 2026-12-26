import { Play } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { get, type Job, type Validation } from "../api.ts";
import { useStore } from "../store.tsx";
import { ValidationFlow } from "../ValidationFlow.tsx";
import { WhyButton } from "../WhyPanel.tsx";
import { ATTACK, clock, day } from "../words.ts";
import "../validate.css";

const RESULT = { seen: "Detected", missed: "Not detected", error: "Could not run", running: "Running" };
const NONE = "Not in the record";

export function ValidatePlace({ path }: { path: string[]; go: (h: string) => void }) {
  const { data, jobs, version, live, mode, start } = useStore();
  const [, , wantHost, wantTechnique] = path.map((p) => p.split("?")[0]);
  const cells = data?.cells ?? [];
  const find = (h?: string, t?: string) => cells.find((c) => c.host === h && c.technique === t);
  const fallback = find(wantHost, wantTechnique) ?? find("web-01", "T1190") ?? cells[0];
  const [pick, setPick] = useState<{ host: string; technique: string } | null>(null);
  useEffect(() => setPick(null), [wantHost, wantTechnique]);
  const cell = (pick && find(pick.host, pick.technique)) || fallback;
  const [sending, setSending] = useState(false);

  const recorded = mode === "recorded" || !!data?.replay;
  const running = recorded ? undefined : jobs.find((j) => j.kind === "canary" && j.state === "running");
  const blocked = recorded ? "Recorded results are read-only." : !live ? "Naseej is not answering. Wait until it reconnects."
    : running ? `Another check is running: ${running.title}. Its steps are shown below.`
    : !cell ? "No devices are being watched yet." : cell.state === "down" ? `The sensor is off. ${cell.reason}` : sending ? "Starting the check." : "";
  const run = async (host: string, technique: string) => {
    setSending(true);
    await start("/canary", { host, technique });
    setSending(false);
  };

  // `?run=1` starts one run. The address is cleaned first, so a reload or a second effect call finds nothing to do.
  useEffect(() => {
    if (!data || !/\?(.*&)?run=1(&|$)/.test(location.hash)) return;
    history.replaceState(history.state, "", location.hash.split("?")[0]);
    if (!blocked && cell) void run(cell.host, cell.technique);
  }, [path.join("/"), !!data]);

  const [saved, setSaved] = useState<{ mode: string; rows: Validation[] | null; jobs: Job[]; error: string }>();
  const last = useRef({ at: 0, mode: "" });
  useEffect(() => {
    const wait = last.current.mode === mode ? Math.max(0, last.current.at + 2000 - Date.now()) : 0;
    const timer = setTimeout(() => {
      last.current = { at: Date.now(), mode };
      Promise.all([get<Validation[]>("/validations?limit=50"), get<Job[]>("/jobs")]).then(
        ([rows, all]) => { if (last.current.mode === mode) setSaved({ mode, rows, jobs: all, error: "" }); },
        (e) => { if (last.current.mode === mode) setSaved((s) => ({ mode, rows: s?.mode === mode ? s.rows : null, jobs: s?.mode === mode ? s.jobs : [], error: e.message })); });
    }, wait);
    return () => clearTimeout(timer);
  }, [version, mode]);
  const current = saved?.mode === mode ? saved : undefined;
  const rows = current?.rows ?? null;
  const known = new Map((current?.jobs ?? []).map((j) => [j.id, j]));
  if (!recorded) for (const j of jobs) known.set(j.id, j);
  const newest = running ?? [...known.values()].filter((j) => j.kind === "canary").sort((a, b) => b.started - a.started)[0] ?? null;

  const toResults = wantHost === "results";
  useEffect(() => {
    if (!toResults) return;
    const frame = requestAnimationFrame(() => document.getElementById("results")?.scrollIntoView());
    return () => cancelAnimationFrame(frame);
  }, [toResults, !!data, !!rows, newest?.id]);

  const seen = rows?.filter((v) => v.result === "seen") ?? [];
  const times = seen.flatMap((v) => (v.latency == null ? [] : [v.latency])).sort((a, b) => a - b);
  const median = times.length ? `${+((times[(times.length - 1) >> 1] + times[times.length >> 1]) / 2).toFixed(2)} s` : NONE.toLowerCase();
  const hosts = [...new Set(cells.map((c) => c.host))];

  return (
    <main id="main" className="vp">
      <h1>Run a validation</h1>
      <p className="vp-intro">A harmless copy of a known attack is sent through the isolated lab, and the real sensors must notice it.</p>
      {recorded ? <p className="vp-recorded glass">You are looking at recorded results. Nothing can be run here.</p> : cell && (
        <form className="vp-form glass" onSubmit={(e) => { e.preventDefault(); if (!blocked) void run(cell.host, cell.technique); }}>
          <label>Device
            <select value={cell.host} onChange={(e) => {
              const next = find(e.target.value, cell.technique) ?? cells.find((c) => c.host === e.target.value)!;
              setPick({ host: next.host, technique: next.technique });
            }}>{hosts.map((h) => <option key={h}>{h}</option>)}</select>
          </label>
          <label>Attack
            <select value={cell.technique} onChange={(e) => setPick({ host: cell.host, technique: e.target.value })}>
              {cells.filter((c) => c.host === cell.host).map((c) => <option key={c.technique} value={c.technique}>{ATTACK[c.technique]?.name ?? c.name}</option>)}
            </select>
          </label>
          <button className="act vp-run" disabled={!!blocked} aria-describedby={blocked ? "vp-why" : undefined}><Play />Run Validation</button>
          {blocked && <p id="vp-why" className="vp-blocked">{blocked}</p>}
        </form>)}
      {!data && <p role="status">Loading.</p>}
      <ValidationFlow job={newest} big />
      <section id="results" className="vp-results glass" aria-labelledby="vp-results">
        <h2 id="vp-results">{recorded ? "Recorded results" : "Results"}</h2>
        {current?.error && <p role="alert">The results could not be loaded. {current.error}</p>}
        {!rows ? !current?.error && <p role="status">Loading.</p> : !rows.length ? <p className="quiet">No validation has been run yet.</p> : <>
          <p className="quiet">{seen.length} of {rows.length} validations detected, median {median}</p>
          <table>
            <thead><tr>{["Time", "Device", "Attack", "Result", "Seconds", "Sensor", "Why"].map((h) => <th key={h} scope="col">{h}</th>)}</tr></thead>
            <tbody>{rows.map((v) => (
              <tr key={v.run}>
                <td data-label="Time">{day(v.sent)}, {clock(v.sent, true)}</td>
                <td data-label="Device">{v.host}</td>
                <td data-label="Attack">{ATTACK[v.technique]?.name ?? v.name}</td>
                <td data-label="Result" className={"vp-" + v.result}><strong>{RESULT[v.result]}</strong>{v.error && <span className="quiet"> {v.error}</span>}</td>
                <td data-label="Seconds">{v.latency ?? NONE}</td>
                <td data-label="Sensor">{v.engines.map((e) => (e === "zeek" ? "Zeek" : e === "suricata" ? "Suricata" : e)).join(" and ") || NONE}</td>
                <td data-label="Why">{v.result === "seen" && v.events[0] ? <WhyButton id={v.events[0]} label="Why?" /> : <span className="quiet">No alert</span>}</td>
              </tr>))}</tbody>
          </table>
        </>}
      </section>
    </main>);
}
