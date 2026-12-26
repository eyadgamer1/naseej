import { Check, ChevronLeft, ChevronRight, CircleDashed, Clock3, LogOut, Maximize, Minimize, Play, ShieldAlert, Unplug } from "lucide-react";
import { Fragment, useCallback, useEffect, useRef, useState } from "react";
import { type ClothData, type Explain, get, type Job, type State, type Validation } from "../api.ts";
import { useStore } from "../store.tsx";
import { segments } from "../marks.ts";
import { RuleText } from "../RuleText.tsx";
import { ValidationFlow } from "../ValidationFlow.tsx";
import { WhyButton } from "../WhyPanel.tsx";
import { Weave } from "../Weave.tsx";
import { ATTACK, clock, day, headline, STATE_WORD } from "../words.ts";
import "../present.css";

const SLIDES = ["Question", "One test", "Why", "Timeline", "Recorded", "Results"];
const SYMBOL = { proven: Check, stale: Clock3, untested: CircleDashed, blind: ShieldAlert, down: Unplug };
const NONE = "Not in the record";
const attack = (t: string) => ATTACK[t]?.name ?? t;
const secs = (s: number | null) => (s === null ? NONE : `${s.toFixed(1)} seconds`);

/** A GET that follows the mode. `fresh` asks again but keeps what is on screen. */
function useGet<T>(path: string | null, fresh?: unknown) {
  const { mode } = useStore();
  const key = `${mode} ${path}`;
  const [got, set] = useState<{ key: string; data?: T; error?: string }>({ key });
  const asked = useRef({ key, n: 0, got: 0 });
  asked.current.key = key;
  useEffect(() => {
    if (!path) return;
    const n = ++asked.current.n, ok = () => key === asked.current.key && n > asked.current.got; // `fresh` changes faster than an answer arrives
    get<T>(path).then((data) => { if (ok()) { asked.current.got = n; set({ key, data }); } },
      (e) => { if (ok()) set((old) => ({ key, data: old.key === key ? old.data : undefined, error: e.message })); });
  }, [key, fresh]);
  return got.key === key ? got : { key };
}

function Waiting({ error }: { error?: string | null }) {
  return error ? <p role="alert">This could not be loaded. {error}</p> : <p role="status">Loading.</p>;
}

function Question({ data, error }: { data: ClothData | null; error: string | null }) {
  if (!data) return <Waiting error={error} />;
  const total = data.cells.length, proven = data.cells.filter((c) => c.state === "proven").length;
  if (!total) return <p>No devices are being watched yet.</p>;
  return <>
    <p className="present-big">{proven}<small> / {total}</small></p>
    <p>{data.down.length ? headline(data.cells, data.down) : "checks are protected. Silence only counts where a test attack was seen."}</p>
  </>;
}

function OneTest({ mine, setMine, toRecorded }: { mine: string | null; setMine: (id: string) => void; toRecorded: () => void }) {
  const { data, error, jobs, live, mode, health, start, setMode } = useStore();
  const [pick, setPick] = useState("web-01|T1190");
  const cells = data?.cells ?? [];
  const chosen = cells.find((c) => `${c.host}|${c.technique}` === pick) ?? cells[0];
  const running = jobs.find((j) => j.kind === "canary" && j.state === "running");
  const job = running ?? jobs.find((j) => j.id === mine);
  const recorded = mode === "recorded" || !!data?.replay;
  const lost = !live || !!health?.checks.some((c) => c.needed && c.ok === false && ["security-onion", "elasticsearch"].includes(c.id));
  if (recorded || lost) return <>
    <p>{recorded ? "You are looking at a recording. No test can be run from it." : "Naseej is not connected. No test can be run now."}</p>
    <div className="present-row">
      <button className="act" onClick={toRecorded}>Go to the recorded attack</button>
      {mode === "recorded" && <button className="plain" onClick={() => setMode("live")}>Back to live</button>}
    </div>
  </>;
  if (!data) return <Waiting error={error} />;
  if (!chosen) return <p>No devices are being watched yet.</p>;
  return <>
    <div className="present-row">
      <button className="act" disabled={!!running} onClick={async () => {
        const started = await start("/canary", { host: chosen.host, technique: chosen.technique });
        if (started) setMine(started.id);
      }}><Play />{running ? "Test is running" : "Run Validation"}</button>
      <select aria-label="Attack and device for the test" value={`${chosen.host}|${chosen.technique}`} onChange={(e) => setPick(e.target.value)}>
        {cells.map((c) => <option key={`${c.host}|${c.technique}`} value={`${c.host}|${c.technique}`}>{attack(c.technique)} on {c.host}</option>)}
      </select>
    </div>
    {job ? <ValidationFlow job={job} big /> : <p>A harmless test attack is sent. Then we wait for the alert.</p>}
  </>;
}

function Why({ tests, error }: { tests?: Validation[]; error?: string }) {
  const { version } = useStore();
  const seen = tests?.find((v) => v.result === "seen" && v.events.length);
  const got = useGet<Explain>(seen ? `/explain/${encodeURIComponent(seen.events[0])}` : null, version);
  if (!tests) return <Waiting error={error} />;
  if (!seen) return <p>No test has been detected yet, so there is nothing to explain.</p>;
  const x = got.data;
  if (!x) return <Waiting error={got.error} />;
  return <>
    <p>{attack(seen.technique)} on {seen.host}, {day(seen.sent)} at {clock(seen.sent, true)}. Rule: <strong>{x.rule.name}</strong></p>
    {x.why.length ? <ul className="present-why">{x.why.slice(0, 3).map((w, i) => <li key={i}>{w}</li>)}</ul> : <p>{NONE}</p>}
    {x.evidence.slice(0, 2).map((e, i) => <div key={i}>
      <h2>{e.label}</h2>
      <pre className="present-record">{segments(e.text, e.marks).map((p, j) => p.marks.length ? <mark key={j}>{p.text}</mark> : <Fragment key={j}>{p.text}</Fragment>)}</pre>
    </div>)}
    <h2>The rule</h2>
    {x.rule.text ? <div className="present-record"><RuleText text={x.rule.text} parts={x.parts} /></div> : <p>{x.rule.why_no_text ?? NONE}</p>}
    <div className="present-row"><WhyButton id={seen.events[0]} label="Show the full explanation" /></div>
  </>;
}

function Timeline({ job, tests, error }: { job?: Job; tests?: Validation[]; error?: string }) {
  type Row = { at: number | null; label: string; state: string; note?: string | null };
  let title: string, rows: Row[];
  if (job?.stages?.length) {
    title = job.title;
    rows = job.stages.map((s) => ({ at: s.ts, label: s.label, state: s.state, note: s.detail }));
  } else {
    if (!tests) return <Waiting error={error} />;
    const v = tests[0];
    if (!v) return <p>No test has been run yet.</p>;
    title = `${attack(v.technique)} on ${v.host}, ${day(v.sent)}`;
    const at = v.received;
    rows = [{ at: v.sent, label: "Test event sent", state: "done" }, {
      at, state: v.result === "seen" ? "done" : v.result === "running" ? "running" : "failed",
      label: v.result === "seen" ? "Detection confirmed" : v.result === "missed" ? "No alert arrived" : v.result === "error" ? "The test could not run" : "Waiting for the alert",
      note: v.error ?? (at === null ? null : `${secs(v.latency)} after the test traffic ended`),
    }];
  }
  return <>
    <p>{title}</p>
    <ol className="present-line" aria-live="polite">{rows.map((r, i) => <li key={i} data-state={r.state}>
      <b>{r.at ? clock(r.at, true) : r.state}</b>
      <span>{r.label}{r.note && <span className="quiet">. {r.note}</span>}</span>
    </li>)}</ol>
  </>;
}

function Matrix({ data }: { data: ClothData }) {
  const attacks = [...new Set(data.cells.map((c) => c.technique))];
  return <>
    <div className="present-scroll" tabIndex={0} role="region" aria-label="State of every device and attack">
      <table className="present-matrix">
        <thead><tr><th scope="col">Device</th>{attacks.map((t) => <th scope="col" key={t}>{attack(t)}</th>)}</tr></thead>
        <tbody>{data.hosts.map((h) => <tr key={h.name}><th scope="row">{h.name}</th>{attacks.map((t) => {
          const state = data.cells.find((c) => c.host === h.name && c.technique === t)?.state;
          if (!state) return <td key={t} />;
          const Icon = SYMBOL[state];
          return <td key={t}><span className="present-state" data-state={state} title={STATE_WORD[state]}><Icon size="1.3em" aria-hidden="true" /><span className="sr">{STATE_WORD[state]}</span></span></td>;
        })}</tr>)}</tbody>
      </table>
    </div>
    <p className="present-row present-matrix">{(Object.keys(SYMBOL) as State[]).map((s) => {
      const Icon = SYMBOL[s];
      return <span className="present-state" data-state={s} key={s}><Icon size="1.2em" aria-hidden="true" />{STATE_WORD[s]}</span>;
    })}</p>
  </>;
}

type Step = { at: number; text: string; hours?: number };

function Recorded() {
  const { data, mode, setMode } = useStore();
  const open = mode === "recorded" || !!data?.replay;
  const [i, setI] = useState(0);
  const replay = useGet<{ steps: Step[] } | null>(open ? "/replay" : null);
  const steps = replay.data?.steps ?? [];
  const s = steps[i];
  const then = useGet<ClothData>(s ? `/cloth?hours=${s.hours ?? 3}&now=${s.at}` : null);
  const switched = useRef(false);
  useEffect(() => () => { if (switched.current) setMode("live"); }, [setMode]); // leaving this slide undoes only its own switch
  if (!open) return <>
    <p>A recorded run: a sensor stops, and the dashboard shows what it can no longer see.</p>
    <div className="present-row"><button className="act" onClick={() => { switched.current = true; setMode("recorded"); }}><Play />Open the recorded run</button></div>
  </>;
  if (!s) return replay.data !== undefined || replay.error ? <p role="alert">The recorded run could not be opened. {replay.error}</p> : <Waiting />;
  return <>
    <div className="present-row present-steps" role="group" aria-label="Recorded steps">
      {steps.map((_, k) => <button key={k} className="plain" aria-pressed={k === i} aria-label={`Step ${k + 1}`} onClick={() => setI(k)}>{k + 1}</button>)}
      {mode === "recorded" && <button className="plain" onClick={() => setMode("live")}>Back to live</button>}
    </div>
    <div aria-live="polite">
      <p>{s.text}</p>
      <p className="quiet">Recorded {day(s.at)}, {clock(s.at, true)}</p>
    </div>
    {then.data ? <Matrix data={then.data} /> : <Waiting error={then.error} />}
  </>;
}

function Results({ tests, error }: { tests?: Validation[]; error?: string }) {
  if (!tests) return <Waiting error={error} />;
  const done = tests.filter((v) => v.result === "seen" || v.result === "missed");
  const median = (vs: Validation[]) => {
    const t = vs.flatMap((v) => (v.result === "seen" && v.latency !== null ? [v.latency] : [])).sort((a, b) => a - b);
    return t.length ? (t[(t.length - 1) >> 1] + t[t.length >> 1]) / 2 : null;
  };
  const seen = (vs: Validation[]) => vs.filter((v) => v.result === "seen").length;
  const failed = tests.filter((v) => v.result === "error").length;
  return <>
    {done.length ? <>
      <p><strong>{seen(done)} of {done.length}</strong> tests were detected. Median time: <strong>{secs(median(done))}</strong>.</p>
      <div className="present-scroll"><table>
        <thead><tr><th scope="col">Attack</th><th scope="col">Detected</th><th scope="col">Median time</th></tr></thead>
        <tbody>{[...new Set(done.map((v) => v.technique))].map((t) => {
          const of = done.filter((v) => v.technique === t);
          return <tr key={t}><th scope="row">{attack(t)}</th><td>{seen(of)} of {of.length}</td><td>{secs(median(of))}</td></tr>;
        })}</tbody>
      </table></div>
    </> : <p>No finished test is in the record.</p>}
    <p className="quiet">From the last {tests.length} saved tests.{failed > 0 && ` ${failed} could not run and are not counted.`}</p>
    <p><strong>This shows that the sensors notice these known tests. It does not show that every attack is noticed.</strong></p>
  </>;
}

export function PresentPlace({ go }: { go: (h: string) => void }) {
  const { data, error, live, mode, health, version, jobs, why, note } = useStore();
  const [i, setI] = useState(0);
  const [mine, setMine] = useState<string | null>(null);
  const [full, setFull] = useState(!!document.fullscreenElement);
  const [refused, setRefused] = useState("");
  const title = useRef<HTMLHeadingElement>(null);
  const tests = useGet<Validation[]>("/validations?limit=50", version);
  const move = useCallback((to: number) => setI(Math.max(0, Math.min(SLIDES.length - 1, to))), []);

  const toggle = useCallback(() => {
    setRefused("");
    const no = () => setRefused("This browser did not allow fullscreen. Try the F11 key.");
    if (document.fullscreenElement) document.exitFullscreen().catch(no);
    else if (document.fullscreenEnabled) document.documentElement.requestFullscreen().catch(no);
    else no();
  }, []);
  useEffect(() => {
    const on = () => setFull(!!document.fullscreenElement); // Escape leaves fullscreen by itself; this only follows
    document.addEventListener("fullscreenchange", on);
    return () => {
      document.removeEventListener("fullscreenchange", on);
      if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
    };
  }, []);

  useEffect(() => {
    const on = (e: KeyboardEvent) => {
      if (why || e.defaultPrevented || e.ctrlKey || e.metaKey || e.altKey) return;
      if (document.querySelector("dialog[open]") || (e.target as Element).closest?.("input, select, textarea, .present-scroll")) return;
      const step = e.key === "ArrowRight" || e.key === "PageDown" ? 1 : e.key === "ArrowLeft" || e.key === "PageUp" ? -1 : 0;
      if (step) { e.preventDefault(); move(i + step); }
      else if (e.key.toLowerCase() === "f" && !e.repeat) toggle();
    };
    addEventListener("keydown", on);
    return () => removeEventListener("keydown", on);
  }, [why, i, move, toggle]);

  useEffect(() => { scrollTo(0, 0); title.current?.focus({ preventScroll: true }); }, [i]);

  const recorded = mode === "recorded" || !!data?.replay;
  const off = !live || !health || health.checks.some((c) => c.needed && c.ok === false);
  const label = recorded ? "Recorded" : !live ? "Live, not connected" : !health || !data ? "Live, checking" : off ? "Live, a check is failing" : data?.source === "security-onion" ? "Live, Security Onion" : "Live, dev pipeline";
  const job = jobs.find((j) => j.id === mine);
  const headings = ["Can we trust a quiet network?", "One test, live", "Why was it detected?", "Timeline", "Recorded attack: a sensor goes silent", "Results"];

  return (
    <main id="main" className="present">
      <div className="present-slide" key={i}>
        {(i === 0 || i === SLIDES.length - 1) && <Weave />}
        <h1 ref={title} tabIndex={-1}>{headings[i]}</h1>
        {i === 0 ? <Question data={data} error={error} />
          : i === 1 ? <OneTest mine={mine} setMine={setMine} toRecorded={() => move(4)} />
          : i === 2 ? <Why tests={tests.data} error={tests.error} />
          : i === 3 ? <Timeline job={job} tests={tests.data} error={tests.error} />
          : i === 4 ? <Recorded />
          : <Results tests={tests.data} error={tests.error} />}
        {note?.bad && <p role="alert">{note.text}</p>}
        {refused && <p role="alert">{refused}</p>}
      </div>
      <nav className="present-bar" aria-label="Presentation">
        <span className="present-mode" role="status" data-kind={recorded ? "recorded" : off ? "off" : "live"}>{label}</span>
        <div className="present-dots">{SLIDES.map((name, k) => <button key={name} aria-current={k === i ? "step" : undefined} title={name} onClick={() => move(k)}><i aria-hidden="true" /><span>{name}</span></button>)}</div>
        <button className="plain" disabled={!i} onClick={() => move(i - 1)}><ChevronLeft />Back</button>
        <button className="plain" disabled={i === SLIDES.length - 1} onClick={() => move(i + 1)}>Next<ChevronRight /></button>
        <button className="plain" aria-pressed={full} onClick={toggle}>{full ? <Minimize /> : <Maximize />}{full ? "Leave fullscreen" : "Fullscreen"}</button>
        <button className="plain" onClick={() => go("/")}><LogOut />Exit</button>
      </nav>
    </main>);
}
