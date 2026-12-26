import { useEffect, useRef, useState } from "react";
import { Activity, ArrowRight, Check, CircleDashed, CircleHelp, Clock3, Database, FileBox, Globe, Grid2x2,
  Laptop, Network, RadioTower, Server, ShieldAlert, SquareTerminal, Table2, Unplug, X } from "lucide-react";
import type { Cell, ClothData, Job, State } from "../api.ts";
import { DemoBar } from "../DemoBar.tsx";
import { useStore } from "../store.tsx";
import { Weave } from "../Weave.tsx";
import { ago, ATTACK, headline, inText, MEANS, span, STATE_WORD } from "../words.ts";

export const testing = (jobs: Job[], c: Cell) => jobs.some((j) => j.state === "running" && j.kind === "canary" && j.title.endsWith(` on ${c.host}`) && j.title.includes(c.name));

const DEVICE = { web: Globe, ssh: SquareTerminal, dns: Network, files: FileBox, client: Laptop, inventory: Database };
const SYMBOL = { proven: Check, stale: Clock3, untested: CircleDashed, blind: ShieldAlert, down: Unplug };
const STATES = Object.keys(STATE_WORD) as State[];

export function Views({ cloth, go }: { cloth: boolean; go: (h: string) => void }) {
  return (
    <div className="views" role="group" aria-label="View">
      <button className="plain" aria-pressed={!cloth} onClick={() => go("/")}><Table2 />Table</button>
      <button className="plain" aria-pressed={cloth} onClick={() => go("/cloth")} title="See these checks over time"><Grid2x2 />Cloth</button>
    </div>);
}

function StateLabel({ state }: { state: State }) {
  const Icon = SYMBOL[state];
  return <><Icon size={15} />{STATE_WORD[state]}</>;
}

function Coverage({ data, go, test }: { data: ClothData; go: (h: string) => void; test: (c: Cell) => Promise<unknown> }) {
  const { jobs } = useStore();
  const protectedCount = data.cells.filter((c) => c.state === "proven").length;
  const total = data.cells.length;
  const summary = headline(data.cells, data.down);
  return (
    <section className="coverage" aria-label="Detection coverage">
      <Weave />
      <div className="readout">
        <p className="intro"><Activity size={18} />Detection coverage</p>
        <h1 aria-label={summary}>
          {data.down.length || !total ? summary : <>
            <span className="count">{protectedCount}<span> / {total}</span></span>
            <span>checks are protected</span>
          </>}
        </h1>
        <div className="actions">
          <NextStep data={data} jobs={jobs} test={test} go={go} />
        </div>
      </div>
    </section>
  );
}

export function StatusPlace({ data, path, go }: { data: ClothData; path: string[]; go: (h: string) => void }) {
  const { start, jobs } = useStore();
  const [filter, setFilter] = useState<State | null>(null);
  const [device, setDevice] = useState("");
  const help = useRef<HTMLDialogElement>(null);
  const panel = useRef<HTMLElement>(null);
  const lastButton = useRef<HTMLButtonElement | null>(null);
  const picked = path[1] === "at" ? data.cells.find((c) => c.host === path[2] && c.technique === path[3]) ?? null : null;
  const test = (c: Cell) => start("/canary", { host: c.host, technique: c.technique });
  const close = () => go("/");
  useEffect(() => {
    if (!picked) return;
    const on = (e: KeyboardEvent) => { if (e.key === "Escape" && !document.querySelector("dialog[open]")) close(); };
    addEventListener("keydown", on);
    return () => removeEventListener("keydown", on);
  }, [picked, go]);
  useEffect(() => {
    if (!picked) {
      if (!document.activeElement?.closest(".guide")) lastButton.current?.focus({ preventScroll: true });
      lastButton.current = null;
      return;
    }
    setDevice(picked.host);
    if (filter && picked.state !== filter) setFilter(null);
    // Do not take the Next button away from someone following a replay.
    if (!document.activeElement?.closest(".guide")) panel.current?.querySelector("button")?.focus({ preventScroll: true });
  }, [picked?.host, picked?.technique]);
  const attacks = Object.keys(ATTACK).filter((t) => data.cells.some((c) => c.technique === t));
  const totals = STATES.map((state) => ({ state, n: data.cells.filter((c) => c.state === state).length }));
  const hosts = data.hosts.filter((h) => !filter || data.cells.some((c) => c.host === h.name && c.state === filter));
  const current = hosts.find((h) => h.name === device) ?? hosts[0];

  return (
    <main id="main" className="status-place">
      <div inert={!!picked}>
        <Coverage data={data} go={go} test={test} />
        <DemoBar data={data} go={go} onReset={() => { setFilter(null); setDevice(""); }} />
      </div>
      <section inert={!!picked} className="board glass" aria-label="Device coverage">
        <div className="board-head">
          <h2>Device matrix</h2>
          <button className="icon" aria-label="How to read the matrix" title="How to read the matrix" onClick={() => help.current?.showModal()}><CircleHelp /></button>
          <Views cloth={false} go={go} />
        </div>
        <div className="filters" role="group" aria-label="Filter devices by check status">
          <button aria-pressed={!filter} onClick={() => setFilter(null)}>All checks <b>{data.cells.length}</b></button>
          {totals.map(({ state, n }) => <button key={state} className={state} aria-pressed={filter === state}
            onClick={() => setFilter(filter === state ? null : state)} disabled={!n && filter !== state}>
            <StateLabel state={state} /><b>{n}</b>
          </button>)}
        </div>
        {current && <label className="device-choice">Device
          <select value={current.name} onChange={(e) => { setDevice(e.target.value); if (picked) go("/"); }}>
            {hosts.map((h) => <option key={h.name} value={h.name}>{h.name} · {h.ip}</option>)}
          </select>
        </label>}
        {hosts.length === 0 ? <p className="empty">{filter ? "No devices match this filter." : "No devices to show."}</p> :
        <div className="scroll" tabIndex={0} role="region" aria-label="Every device and attack">
          <table className="matrix">
            <thead><tr><th scope="col">Device</th>{attacks.map((t) => <th scope="col" key={t}>{ATTACK[t].name}</th>)}</tr></thead>
            <tbody>{hosts.map((h) => {
              const Icon = DEVICE[h.name.split("-")[0] as keyof typeof DEVICE] ?? Server;
              return <tr key={h.name} className={current === h ? "current" : undefined}>
                <th scope="row"><div className="device"><Icon /><span>{h.name}<code>{h.ip}</code></span></div></th>
                {attacks.map((t) => {
                  const c = data.cells.find((x) => x.host === h.name && x.technique === t);
                  return <td key={t} className={!c ? "na" : filter && c.state !== filter ? "other" : undefined}>
                    {c ? <>
                      <span className="mobile-tech">{ATTACK[t].name}</span>
                      <button className={"cell " + c.state} aria-pressed={c === picked} aria-label={`${ATTACK[t].name} on ${h.name}: ${STATE_WORD[c.state]}`}
                        onClick={(e) => { lastButton.current = e.currentTarget; go(c === picked ? "/" : `/at/${c.host}/${t}`); }}>
                        <StateLabel state={c.state} />
                      </button>
                    </> : <span title="Does not apply"><span aria-hidden>–</span><span className="sr">Does not apply</span></span>}
                  </td>;
                })}
              </tr>;
            })}</tbody>
          </table>
        </div>}
      </section>
      {picked && <>
        <button className="scrim" tabIndex={-1} onClick={close} aria-label="Dismiss check" />
        <aside ref={panel} className="check-panel glass" aria-label="Details" aria-live="polite">
          <div className="panel-head"><span><RadioTower size={16} />Check details</span>
            <button className="icon" onClick={close} aria-label="Close details"><X /></button></div>
          <CellDetail cell={picked} now={data.now} busy={testing(jobs, picked)} test={() => test(picked)} ttl={data.proof_ttl} replay={data.replay} />
        </aside>
      </>}
      <dialog ref={help} aria-label="Matrix key">
        <form method="dialog"><h2>How to read the matrix</h2><button className="icon" aria-label="Close"><X /></button></form>
        <p>Choose a check to see its evidence{data.replay ? "." : " or run a test."} Protection means a sensor detected the test. It does not mean the attack was blocked.</p>
        <dl className="meanings">{STATES.map((s) => <div key={s}><dt><span className={"cell " + s}><StateLabel state={s} /></span></dt><dd>{MEANS[s]}</dd></div>)}</dl>
        <p className="quiet">A dash means the check does not apply to that device.</p>
      </dialog>
    </main>);
}

const URGENT: State[] = ["blind", "stale", "untested"];

/** One button: the most useful thing to do now. */
function NextStep({ data, jobs, test, go }: { data: ClothData; jobs: Job[]; test: (c: Cell) => Promise<unknown>; go: (h: string) => void }) {
  const c = URGENT.map((s) => data.cells.find((x) => x.state === s)).find(Boolean);
  const { live } = useStore();
  const [pending, setPending] = useState(false);
  const weak = data.down.length ? undefined : c;
  const action = data.replay ? undefined : weak;
  const what = weak && `${inText(ATTACK[weak.technique]?.name ?? weak.name)} on ${weak.host}`;
  const text = data.replay ? (what ? `Look at ${what}` : "See the checks over time") : data.down.length ? "Check the sensors"
    : action ? `Test ${what}` : "Run a practice attack";
  const busy = action && (pending || jobs.some((j) => j.state === "running" && j.kind === "canary"));
  const run = async () => {
    if (!action) return go(!data.replay ? "/lab" : weak ? `/at/${weak.host}/${weak.technique}` : "/cloth");
    setPending(true);
    try { await test(action); } finally { setPending(false); }
  };
  return <button className="act next-step" disabled={busy || (!!action && !live)} onClick={run}>
    {busy ? "Testing now" : text}<ArrowRight size={17} />
  </button>;
}

export function CellDetail({ cell: c, now, busy, test, ttl, replay }: { cell: Cell; now: number; busy: boolean; test: () => Promise<unknown>; ttl: number; replay: boolean }) {
  const attack = ATTACK[c.technique];
  const { live } = useStore();
  const [pending, setPending] = useState(false);
  const check = async () => {
    setPending(true);
    try { await test(); } finally { setPending(false); }
  };
  return (
    <>
      <h2>{attack?.name ?? c.name} on {c.host}</h2>
      <p><span className={"cell " + c.state}><StateLabel state={c.state} /></span></p>
      <p>{MEANS[c.state]}</p>
      {attack && <p className="quiet">{attack.name}: {attack.means}</p>}
      {!replay && (c.state === "down" ? <p>Start the sensor first. A test cannot work without it.</p>
        : <button className="act" disabled={busy || pending || !live} onClick={check}>{busy || pending ? "Testing now" : "Test now"}</button>)}
      {c.sentence.includes("except") && <p className="loss">{c.sentence}</p>}
      <details className="more"><summary>Show details</summary>
        <p>{c.sentence}</p>
        <p>{c.reason}</p>
        <p>{c.proven_at ? `Last alert from a test: ${ago(now - c.proven_at)}.` : "No test has raised an alert here yet."}</p>
        {c.state === "proven" && <p>This lasts {span(ttl)} after the test, or less if the rules or the sensor change.</p>}
        {c.fray?.total != null && <p>{c.fray.total - c.fray.escaped.length} of {c.fray.total} variations of this attack were still caught by some rule.</p>}
        <p>A test replays a small recorded attack in the lab network and waits for the real alert. MITRE ATT&amp;CK number: {c.technique}.</p>
      </details>
    </>);
}
