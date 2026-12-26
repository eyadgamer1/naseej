import { Check, Minus, X } from "lucide-react";
import { useEffect, useState } from "react";
import { get, type Job, type NEvent, type Stage } from "./api.ts";
import { useStore } from "./store.tsx";
import { WhyButton } from "./WhyPanel.tsx";
import { ATTACK, clock, day } from "./words.ts";
import "./validate.css";

const STEPS = [["preparing", "Preparing test"], ["sent", "Test event sent"], ["processing", "Sensor processing"],
  ["received", "Alert received"], ["confirmed", "Detection confirmed"]] as const;
const WORD: Record<Stage["state"], string> = { waiting: "Waiting", running: "Running", done: "Done", failed: "Failed", skipped: "Skipped" };
const SEVERITY: Record<number, string> = { 1: "High", 2: "Medium", 3: "Low" };
const NONE = "Not in the record";

export function ValidationFlow({ job, big }: { job: Job | null; big?: boolean }) {
  const stages = job?.stages;
  const busy = !!stages?.some((s) => s.state === "running");
  // The clock only counts the seconds on screen. It never changes the state of a step.
  const [now, setNow] = useState(() => Date.now() / 1000);
  useEffect(() => {
    if (!busy) return;
    setNow(Date.now() / 1000);
    const every = setInterval(() => setNow(Date.now() / 1000), 1000);
    return () => clearInterval(every);
  }, [busy]);
  const last = stages && [...stages].reverse().find((s) => s.state !== "waiting" && s.state !== "skipped");
  const seen = job?.state === "done" && !!job.result?.seen;
  return (
    <div className={"vf" + (big ? " vf-big" : "")}>
      <p className="sr" aria-live="polite">{!job ? "" : job.state !== "running" ? (seen ? "Detected." : job.state === "failed" || job.result?.error ? "Could not finish." : "Not detected.") : last ? `${last.label}: ${WORD[last.state]}.` : ""}</p>
      {!job && <p className="quiet">No check yet. When you run one, these five steps fill in as the lab reports them.</p>}
      {job && <p className="vf-title"><strong>{job.title}</strong> <span className="quiet">{day(job.started)}, {clock(job.started, true)}</span></p>}
      {job && !stages && <p className="quiet">The steps of this check: {NONE}.</p>}
      {(!job || stages) && <ol className="vf-track glass" aria-label="Steps of the check">{STEPS.map(([key, label]) => {
        const s = stages?.find((x) => x.key === key);
        const state = s?.state ?? "waiting";
        const since = stages?.reduce((t, x) => (x.state === "done" && x.ts ? Math.max(t, x.ts) : t), job!.started) ?? 0;
        return (
          <li key={key} className={"vf-" + state}>
            <span className="vf-dot" aria-hidden="true">{state === "done" ? <Check /> : state === "failed" ? <X /> : state === "skipped" ? <Minus /> : null}</span>
            <strong>{s?.label ?? label}</strong>
            <span className="vf-when">{WORD[state]}
              {state === "running" && `, ${Math.max(0, Math.floor(now - since))} s`}
              {state === "done" && `, ${s!.ts ? `at ${Math.max(0, s!.ts - job!.started).toFixed(1)} s` : NONE}`}</span>
          </li>);
      })}</ol>}
      {job && job.state !== "running" && <Result key={job.id} job={job} />}
    </div>);
}

function Result({ job }: { job: Job }) {
  const { mode, start, jobs } = useStore();
  const r = job.result;
  const seen = job.state === "done" && !!r?.seen;
  const id: string | undefined = seen ? r.events?.[0] : undefined;
  const [event, setEvent] = useState<NEvent | null>();
  useEffect(() => {
    if (!id) return setEvent(null);
    let stop = false;
    get<NEvent[]>(`/events?id=${encodeURIComponent(id)}`).then((e) => { if (!stop) setEvent(e[0] ?? null); }, () => { if (!stop) setEvent(null); });
    return () => { stop = true; };
  }, [id]);
  const label = <p className="vf-source quiet">{mode === "recorded" ? "Recorded result" : "Live result"}{r?.source && r.source !== "security-onion" ? ", from the dev pipeline, not Security Onion" : ""}</p>;

  if (!seen) {
    const failed = job.stages?.find((s) => s.state === "failed");
    const broke = job.state === "failed" || !!r?.error;
    return (
      <section className="vf-result vf-bad glass" aria-label="Result">
        {label}
        <h2>{broke ? "Could not finish" : "Not detected"}</h2>
        <p>{failed?.detail ?? r?.error ?? job.error ?? `Reason: ${NONE}`}</p>
        <p className="quiet">{broke ? (job.stages?.some((s) => s.key === "received" && s.state === "done") ? "An alert arrived, but it does not count as proof." : "We do not know if the sensors would notice this attack.")
          : "The harmless test was sent, but no alert arrived in time. The sensors may not notice this attack right now."}</p>
        <div className="vf-actions">
          {mode === "live" && (r?.host
            ? <button className="act" disabled={jobs.some((j) => j.kind === "canary" && j.state === "running")} onClick={() => start("/canary", { host: r.host, technique: r.technique })}>Try again</button>
            : <a className="link" href="#/validate">Try again</a>)}
          <a className="link" href="#/">Check the connection</a>
        </div>
      </section>);
  }

  const raw = (event?.raw ?? {}) as { proto?: unknown; alert?: { metadata?: { attack_technique?: unknown[] } } };
  const technique = String(raw.alert?.metadata?.attack_technique?.[0] ?? r.technique ?? "");
  const received = job.stages?.find((s) => s.key === "received")?.ts;
  const fields: [string, unknown][] = [
    ["Detection time", received && clock(received, true)],
    ["Source IP", event?.src], ["Source port", event?.sport],
    ["Destination IP", event?.dst], ["Destination port", event?.dport],
    ["Protocol", raw.proto && String(raw.proto).toUpperCase()],
    ["Timestamp", event && `${day(event.ts)}, ${clock(event.ts, true)}`],
    ["Engine", event && (event.engine === "zeek" ? "Zeek" : "Suricata")],
    ["Severity", event && SEVERITY[event.severity]],
    ["MITRE ATT&CK technique", technique && `${technique}${ATTACK[technique] ? `, ${ATTACK[technique].name}` : ""}`],
    ["Rule name", event?.name], ["Rule SID", event?.sid],
    ["Detection result", "Detected: the expected alert arrived"],
  ];
  return (
    <section className="vf-result vf-good glass" aria-label="Result">
      {label}
      <h2>{r.latency == null ? `Detected. Time: ${NONE}` : `Detected in ${r.latency} seconds`}</h2>
      {r.latency != null && <p className="quiet">Counted from the end of the test traffic to the alert.</p>}
      {event === undefined ? <p className="quiet">Loading the alert.</p> : <dl className="vf-fields">{fields.map(([k, v]) =>
        <div key={k}><dt>{k}</dt><dd className={v == null || v === "" ? "quiet" : ""}>{v == null || v === "" ? NONE : String(v)}</dd></div>)}</dl>}
      {id && <div className="vf-actions vf-why"><WhyButton id={id} /></div>}
    </section>);
}
