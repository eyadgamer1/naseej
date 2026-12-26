import { useEffect, useMemo, useRef } from "react";
import type { Cell, ClothData, State } from "../api.ts";
import { Cloth, KnotMark, Swatch } from "../cloth/Cloth.tsx";
import { useStore } from "../store.tsx";
import { headline, STATE_WORD } from "../words.ts";
import { CellDetail, testing, Views } from "./StatusPlace.tsx";
import { ThreadPanel } from "./ThreadPanel.tsx";
import "../rules.css";

const LEGEND: [State, string][] = [["proven", "tight weave"], ["stale", "loose weave"], ["untested", "bare threads"], ["blind", "torn"], ["down", "a hole"]];

export function ClothPlace({ data, path, go }: { data: ClothData; path: string[]; go: (h: string) => void }) {
  const { start, jobs, hours, setHours } = useStore();
  const picked = path[2] === "at" ? data.cells.find((c) => c.host === path[3] && c.technique === path[4]) ?? null : null;
  const host = path[2] === "host" ? path[3] : null;
  const knot = path[2] === "thread" ? data.knots.find((k) => k.id === path[3]) ?? null : null;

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
      go("/cloth");
    };
    addEventListener("keydown", on);
    return () => removeEventListener("keydown", on);
  }, [knot, picked, host, go]);

  const pulled = useMemo(() => (knot ? { knot, panel: <ThreadPanel id={knot.id} onClose={() => go("/cloth")} /> } : null), [knot, go]);
  const test = (c: Cell) => start("/canary", { host: c.host, technique: c.technique });

  return (
    <main id="main" className="cloth-place">
      <div className="say">
        <div>
          <p className="intro">The cloth shows the same checks over time. The newest time is at the top.</p>
          <h1>{headline(data.cells, data.down)}</h1>
        </div>
        <div className="tools">
          <label className="span">Show <select value={hours} onChange={(e) => setHours(Number(e.target.value))}>
            <option value="1">the last hour</option><option value="3">the last 3 hours</option><option value="8">the last 8 hours</option><option value="24">the last 24 hours</option></select></label>
          <Views cloth go={go} />
        </div>
      </div>
      <ul className="legend" aria-label="Legend">
        {LEGEND.map(([s, text]) => <li key={s}><Swatch state={s} /><strong>{STATE_WORD[s]}</strong> {text}</li>)}
        <li><KnotMark severity={1} loose={0} /><strong>Alerts</strong> a red knot</li>
        <li><KnotMark severity={1} loose={0} test /><strong>Our test</strong> a cross</li>
      </ul>
      <div className={"loom" + (knot ? " open" : "")}>
        <section aria-label="The cloth: newest at the top">
          <Cloth data={data} rowH={Math.max(3, 620 / data.times.length)} selected={picked} onSelect={(c) => go(`/cloth/at/${c.host}/${c.technique}`)}
            onHost={(h) => go(`/cloth/host/${h}`)} pulled={pulled} onPull={(k) => go(`/cloth/thread/${k.id}`)} />
        </section>
        <aside aria-label="Details" aria-live="polite" inert={!!knot}>
          {picked ? <CellDetail cell={picked} now={data.now} busy={testing(jobs, picked)} test={() => test(picked)} ttl={data.proof_ttl} replay={data.replay} />
            : host ? <HostDetail name={host} data={data} go={go} />
            : <><h2>How to read it</h2><p>Each group of lines is a device. Each line is one kind of attack.</p><p>Choose a name at the top to see its state. Choose a red knot to see the alerts.</p></>}
        </aside>
      </div>
    </main>
  );
}

function HostDetail({ name, data, go }: { name: string; data: ClothData; go: (h: string) => void }) {
  return (
    <>
      <h2>{name}</h2>
      <ul className="weakest">{data.cells.filter((c) => c.host === name).map((c) => (
        <li key={c.technique}><button className="link" onClick={() => go(`/cloth/at/${c.host}/${c.technique}`)}><Swatch state={c.state} /><span>{c.sentence}</span></button></li>))}</ul>
    </>
  );
}
