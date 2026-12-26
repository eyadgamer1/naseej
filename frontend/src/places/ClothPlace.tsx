import { useEffect, useMemo, useRef, useState } from "react";
import type { Cell, ClothData, Knot, State } from "../api.ts";
import { Cloth, KnotMark, Swatch } from "../cloth/Cloth.tsx";
import { useStore } from "../store.tsx";
import { ago, headline, SHORT, STATE_WORD } from "../words.ts";
import { ThreadPanel } from "./ThreadPanel.tsx";

const KEY: [State, string][] = [
  ["proven", "Tight weave. A test attack was seen here, so silence can be trusted."],
  ["stale", "Loose weave. The proof is old, or something changed since."],
  ["untested", "Bare threads. Nobody has tested this."],
  ["blind", "Torn. A test attack was sent and nobody noticed."],
  ["down", "A hole. The sensor is not delivering."],
];

export function ClothPlace({ data, path, go }: { data: ClothData; path: string[]; go: (h: string) => void }) {
  const { start, jobs, hours, setHours } = useStore();
  const [table, setTable] = useState(false);
  const picked = path[1] === "at" ? data.cells.find((c) => c.host === path[2] && c.technique === path[3]) ?? null : null;
  const host = path[1] === "host" ? path[2] : null;
  const knot = path[1] === "thread" ? data.knots.find((k) => k.id === path[2]) ?? null : null;

  // However a thread was put back, the focus returns to its knot.
  const open = useRef<string | null>(null);
  useEffect(() => {
    if (!knot && open.current) (document.querySelector(`[data-knot="${open.current}"]`) as HTMLElement)?.focus({ preventScroll: true });
    open.current = knot?.id ?? null;
  }, [knot?.id]);

  // Escape puts the cloth back exactly where it was.
  useEffect(() => {
    if (!knot && !picked && !host) return;
    const on = (e: KeyboardEvent) => {
      if (e.key !== "Escape" || document.querySelector("dialog[open]")) return;
      go("/");
    };
    addEventListener("keydown", on);
    return () => removeEventListener("keydown", on);
  }, [knot, picked, host, go]);

  const pulled = useMemo(() => (knot ? { knot, panel: <ThreadPanel id={knot.id} onClose={() => go("/")} /> } : null), [knot, go]);
  const busy = (c: Cell) => jobs.some((j) => j.state === "running" && j.kind === "canary" && j.title.endsWith(` on ${c.host}`) && j.title.includes(c.name));
  const prove = (c: Cell) => start("/canary", { host: c.host, technique: c.technique });
  const weak = data.cells.filter((c) => c.state !== "proven" && c.state !== "down");

  return (
    <main className="cloth-place">
      <div className="say">
        <h1>{headline(data.cells, data.down)}</h1>
        <div className="tools">
          <label className="span">Show <select value={hours} onChange={(e) => setHours(Number(e.target.value))}>
            <option value="1">the last hour</option><option value="3">the last 3 hours</option><option value="8">the last 8 hours</option><option value="24">the last 24 hours</option></select></label>
          <button className="plain" aria-pressed={table} onClick={() => setTable(!table)}>{table ? "Show as cloth" : "Show as table"}</button>
        </div>
      </div>
      <div className={"loom" + (knot ? " open" : "")}>
        <section aria-label={table ? "Table of every watched place" : "The cloth: newest at the top"}>
          {table ? <CellTable cells={data.cells} now={data.now} prove={prove} pull={data.knots} go={go} />
            : <Cloth data={data} rowH={Math.max(3, 620 / data.times.length)} selected={picked} onSelect={(c) => go(`/at/${c.host}/${c.technique}`)}
                onHost={(h) => go(`/host/${h}`)} pulled={pulled} onPull={(k) => go(`/thread/${k.id}`)} />}
        </section>
        <aside aria-label="Details" aria-live="polite" inert={!!knot}>
          {picked ? <CellDetail cell={picked} now={data.now} busy={busy(picked)} prove={() => prove(picked)} ttl={data.proof_ttl} replay={data.replay} />
            : host ? <HostDetail name={host} data={data} go={go} />
            : <Key weak={weak} go={go} />}
        </aside>
      </div>
    </main>
  );
}

function Key({ weak, go }: { weak: Cell[]; go: (h: string) => void }) {
  const worst = [...weak].sort((a, b) => "bsu".indexOf(a.state === "blind" ? "b" : a.state === "stale" ? "s" : "u") - "bsu".indexOf(b.state === "blind" ? "b" : b.state === "stale" ? "s" : "u"));
  return (
    <>
      <h2>How to read the cloth</h2>
      <p>Each group of vertical threads is a host, with one thread for each kind of attack. Thicker threads carried more traffic. Each row is five minutes, and the newest is at the top.</p>
      <dl className="key">
        {KEY.map(([s, text]) => <div key={s}><dt><Swatch state={s} />{STATE_WORD[s]}</dt><dd>{text}</dd></div>)}
        <div><dt><KnotMark severity={1} loose={0} />Knot</dt><dd>Alerts that belong together. Bigger is more severe, and a small cross-stitch is our own test. Loose fibres are variations that got past every detection.</dd></div>
      </dl>
      {worst.length > 0 && <>
        <h2>Weakest places</h2>
        <ul className="weakest">{worst.slice(0, 4).map((c) => (
          <li key={c.host + c.technique}><button className="link" onClick={() => go(`/at/${c.host}/${c.technique}`)}><Swatch state={c.state} /><span>{c.sentence}</span></button></li>))}</ul>
      </>}
    </>
  );
}

function CellDetail({ cell: c, now, busy, prove, ttl, replay }: { cell: Cell; now: number; busy: boolean; prove: () => void; ttl: number; replay: boolean }) {
  return (
    <>
      <p className="state-line"><Swatch state={c.state} />{STATE_WORD[c.state]}</p>
      <h2 className="sentence">{c.sentence}</h2>
      {c.proven_at && <p>Last proven {ago(now - c.proven_at)}.</p>}
      {c.state === "proven" && <p>This proof runs out {ttl >= 3600 ? `${Math.round(ttl / 3600)} hours` : `${Math.round(ttl / 60)} minutes`} after the test, or sooner if the rules, the sensor or a suppression change.</p>}
      {c.fray?.total != null && <p>In the last fray test, <strong>{c.fray.total - c.fray.escaped.length} of {c.fray.total}</strong> variations of this attack were still caught by some detection.</p>}
      {!replay && (c.state === "down"
        ? <p>Bring the sensor back first. A test cannot pass through it now.</p>
        : <button className="act" disabled={busy} onClick={prove}>{busy ? "Testing now" : c.state === "proven" ? "Prove it again" : "Prove it"}</button>)}
      {!replay && <p className="quiet">This replays a small recorded attack on the lab network and waits for the real alert.</p>}
    </>
  );
}

function HostDetail({ name, data, go }: { name: string; data: ClothData; go: (h: string) => void }) {
  return (
    <>
      <h2>{name}</h2>
      <ul className="weakest">{data.cells.filter((c) => c.host === name).map((c) => (
        <li key={c.technique}><button className="link" onClick={() => go(`/at/${c.host}/${c.technique}`)}><Swatch state={c.state} /><span>{c.sentence}</span></button></li>))}</ul>
    </>
  );
}

function CellTable({ cells, now, prove, pull, go }: { cells: Cell[]; now: number; prove: (c: Cell) => void; pull: Knot[]; go: (h: string) => void }) {
  const { data, hours } = useStore();
  return (
    <div className="scroll" tabIndex={0} role="region" aria-label="Every watched place">
      <table>
        <thead><tr><th scope="col">Host</th><th scope="col">Attack</th><th scope="col">State</th><th scope="col">Last proven</th><th scope="col">Why</th><th scope="col">{hours === 1 ? "Alerts, last hour" : `Alerts, ${hours} hours`}</th><th scope="col"><span className="sr">Action</span></th></tr></thead>
        <tbody>{cells.map((c, i) => {
          const knots = pull.filter((k) => k.hosts.includes(c.host));
          return (
            <tr key={c.host + c.technique} className={i && cells[i - 1].host !== c.host ? "next" : ""}>
              <th scope="row">{c.host}</th>
              <td>{c.name} <span className="quiet">{c.technique}</span></td>
              <td><span className="state-line"><Swatch state={c.state} />{STATE_WORD[c.state]}</span></td>
              <td>{c.proven_at ? ago(now - c.proven_at) : "never"}</td>
              <td>{c.reason}</td>
              <td>{(!i || cells[i - 1].host !== c.host) && (knots.length ? <button className="link" onClick={() => go("/threads")}>{knots.reduce((n, k) => n + k.count, 0)} in {knots.length} {knots.length === 1 ? "thread" : "threads"}</button> : "none")}</td>
              <td>{!data?.replay && c.state !== "down" && <button className="plain" onClick={() => prove(c)} aria-label={`Prove ${SHORT[c.technique]} on ${c.host}`}>Prove it</button>}</td>
            </tr>);
        })}</tbody>
      </table>
    </div>
  );
}
