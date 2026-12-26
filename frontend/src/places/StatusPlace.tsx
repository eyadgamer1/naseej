import { useEffect } from "react";
import type { Cell, ClothData, Job, State } from "../api.ts";
import { useStore } from "../store.tsx";
import { ago, ATTACK, headline, inText, MEANS, span, STATE_WORD } from "../words.ts";

export const testing = (jobs: Job[], c: Cell) => jobs.some((j) => j.state === "running" && j.kind === "canary" && j.title.endsWith(` on ${c.host}`) && j.title.includes(c.name));

/** The two ways to look at the same data. */
export function Views({ cloth, go }: { cloth: boolean; go: (h: string) => void }) {
  return (
    <div className="views" role="group" aria-label="View">
      <button className="plain" aria-pressed={!cloth} onClick={() => go("/")}>Table</button>
      <button className="plain" aria-pressed={cloth} onClick={() => go("/cloth")}>Cloth</button>
    </div>);
}

export function StatusPlace({ data, path, go }: { data: ClothData; path: string[]; go: (h: string) => void }) {
  const { start, jobs } = useStore();
  const picked = path[1] === "at" ? data.cells.find((c) => c.host === path[2] && c.technique === path[3]) ?? null : null;
  const test = (c: Cell) => start("/canary", { host: c.host, technique: c.technique });
  useEffect(() => {
    if (!picked) return;
    const on = (e: KeyboardEvent) => { if (e.key === "Escape" && !document.querySelector("dialog[open]")) go("/"); };
    addEventListener("keydown", on);
    return () => removeEventListener("keydown", on);
  }, [picked, go]);
  const attacks = Object.keys(ATTACK).filter((t) => data.cells.some((c) => c.technique === t));
  return (
    <main className="status-place">
      <div className="say">
        <div>
          <p className="intro">This page shows which attacks we would notice on each device.</p>
          <h1>{headline(data.cells, data.down)}</h1>
          <NextStep data={data} jobs={jobs} test={test} go={go} />
        </div>
        <Views cloth={false} go={go} />
      </div>
      <div className="board">
        <div className="scroll" tabIndex={0} role="region" aria-label="Every device and attack">
          <table className="matrix">
            <thead><tr><th scope="col">Device</th>{attacks.map((t) => <th scope="col" key={t}>{ATTACK[t].name}</th>)}</tr></thead>
            <tbody>{data.hosts.map((h) => (
              <tr key={h.name}><th scope="row">{h.name}</th>{attacks.map((t) => {
                const c = data.cells.find((x) => x.host === h.name && x.technique === t);
                return <td key={t}>{c ? <button className={"cell " + c.state} aria-pressed={c === picked} aria-label={`${ATTACK[t].name} on ${h.name}: ${STATE_WORD[c.state]}`}
                  onClick={() => go(`/at/${c.host}/${t}`)}>{STATE_WORD[c.state]}</button> : <span className="quiet"><span aria-hidden>–</span><span className="sr">Does not apply</span></span>}</td>;
              })}</tr>))}</tbody>
          </table>
        </div>
        <aside aria-label="Details" aria-live="polite">
          {picked ? <CellDetail cell={picked} now={data.now} busy={testing(jobs, picked)} test={() => test(picked)} ttl={data.proof_ttl} replay={data.replay} />
            : <><h2>What the words mean</h2>
              <dl className="meanings">{(Object.keys(STATE_WORD) as State[]).map((s) => <div key={s}><dt><span className={"cell " + s}>{STATE_WORD[s]}</span></dt><dd>{MEANS[s]}</dd></div>)}</dl>
              <p className="quiet">Choose a box in the table to see more or to test it.</p></>}
        </aside>
      </div>
    </main>);
}

const URGENT: State[] = ["blind", "stale", "untested"];

/** One button: the most useful thing to do now. */
function NextStep({ data, jobs, test, go }: { data: ClothData; jobs: Job[]; test: (c: Cell) => void; go: (h: string) => void }) {
  const c = URGENT.map((s) => data.cells.find((x) => x.state === s)).find(Boolean);
  const [text, run] = data.replay ? ["See the alerts", () => go("/threads")]
    : data.down.length ? ["Check the sensors", () => go("/lab")]
    : c ? [`Test ${inText(ATTACK[c.technique]?.name ?? c.name)} on ${c.host}`, () => test(c)] : ["Run a practice attack", () => go("/lab")];
  const busy = !data.replay && !data.down.length && jobs.some((j) => j.state === "running" && j.kind === "canary");
  return <button className="act next-step" disabled={busy} onClick={run as () => void}>{busy ? "Testing now" : text as string}</button>;
}

export function CellDetail({ cell: c, now, busy, test, ttl, replay }: { cell: Cell; now: number; busy: boolean; test: () => void; ttl: number; replay: boolean }) {
  const attack = ATTACK[c.technique];
  return (
    <>
      <h2>{attack?.name ?? c.name} on {c.host}</h2>
      <p><span className={"cell " + c.state}>{STATE_WORD[c.state]}</span></p>
      <p>{MEANS[c.state]}</p>
      {attack && <p className="quiet">{attack.name}: {attack.means}</p>}
      {!replay && (c.state === "down" ? <p>Start the sensor first. A test cannot work without it.</p>
        : <button className="act" disabled={busy} onClick={test}>{busy ? "Testing now" : "Test now"}</button>)}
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
