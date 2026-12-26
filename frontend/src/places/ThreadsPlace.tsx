import { useState } from "react";
import { KnotMark } from "../cloth/Cloth.tsx";
import { useStore } from "../store.tsx";
import { about, clock, type Filters, list, matches, plural, severityWord, techniques } from "../words.ts";
import { Chips, ThreadPanel, useThreads } from "./ThreadPanel.tsx";

const NONE: Filters = { severity: 0, sensor: "", query: "" };

export function ThreadsPlace({ id, go }: { id?: string; go: (h: string) => void }) {
  const { data } = useStore();
  const [all, error] = useThreads();
  const [tests, setTests] = useState(false);
  const [older, setOlder] = useState(false);
  const [f, setF] = useState(NONE);
  if (!all) return <main id="main">{error ? <p role="alert">{error}</p> : <p>Reading the records.</p>}</main>;

  const mine = all.filter((t) => tests || !t.canary), ours = all.filter((t) => t.canary).length;
  const shown = mine.filter((t) => matches(t, f, { engines: t.engines, rules: t.rules.join("\n") })), filtered = mine.length - shown.length;
  const selected = id ?? shown[0]?.id;
  const set = (part: Partial<Filters>) => setF({ ...f, ...part });
  return (
    <main id="main" className={"threads-place" + (id ? " selected" : "")}>
      <section className="spool" aria-label="Threads">
        <p className="intro">Alerts grouped by activity</p>
        <h1>{all.length > ours ? plural(all.length - ours, "alert group") + " in the last 24 hours" : "No alerts in the last 24 hours"}</h1>
        <p className="al-source">{data?.replay ? "Recorded evidence. Not happening now." : "Live records."}</p>
        {error && <p role="alert">{error}</p>}
        <form className="al-filters" role="search" onSubmit={(e) => e.preventDefault()}>
          <label className="al-wide">Search name, device, IP or rule<input type="search" value={f.query} onChange={(e) => set({ query: e.target.value })} /></label>
          <label>Severity<select value={f.severity} onChange={(e) => set({ severity: +e.target.value })}>
            <option value={0}>All</option>{[1, 2, 3].map((n) => <option key={n} value={n}>{severityWord(n)}</option>)}</select></label>
          <label>Sensor<select value={f.sensor} onChange={(e) => set({ sensor: e.target.value })}>
            <option value="">All</option><option value="suricata">Suricata</option><option value="zeek">Zeek</option></select></label>
          <label className="al-check al-wide"><input type="checkbox" checked={tests} onChange={() => {
            if (tests && all.some((t) => t.id === id && t.canary)) go("/threads");
            setTests(!tests);
          }} />Show our own tests</label>
        </form>
        <div aria-live="polite" className="quiet">
          {!tests && ours > 0 && <p>{ours === 1 ? "1 group is our own test and is hidden." : `${ours} groups are our own tests and are hidden.`}</p>}
          {filtered > 0 && <p>{plural(filtered, "group")} hidden by the filters. <button className="link" onClick={() => setF(NONE)}>Clear filters</button></p>}
        </div>
        {!shown.length && !filtered && <p>Quiet does not always mean safe. <button className="link" onClick={() => go("/")}>Check the Dashboard</button> to see where this silence is proven.</p>}
        <ul>{shown.filter((t, i) => older || i < 8 || t.id === id).map((t) => (
          <li key={t.id}><button aria-current={t.id === selected || undefined} onClick={() => go(`/threads/${t.id}`)}>
            <KnotMark severity={t.severity} loose={t.escaped} test={!!t.canary} />
            <span><strong>{about(t)}</strong>{techniques(t.marks).length > 1 && <Chips found={techniques(t.marks)} />}<span className="quiet">{t.title}</span><span className="quiet">{severityWord(t.severity)}, {clock(t.end)}, {t.actor_name} to {list(t.target_names.slice(0, 2)) || "an unnamed target"}{t.target_names.length > 2 && ` and ${t.target_names.length - 2} more`}, {plural(t.alerts.length, "alert")}{t.canary && ". Our own test"}</span></span>
          </button></li>))}</ul>
        {shown.length > 8 && <button className="plain" onClick={() => setOlder(!older)}>{older ? "Show the newest 8 only" : `Show ${shown.length - 8} older`}</button>}
      </section>
      <section className="pulled" aria-label="The chosen thread">
        {id && <button className="plain back-groups" onClick={() => go("/threads")}>Back to alert groups</button>}
        {selected && <ThreadPanel id={selected} />}
      </section>
    </main>);
}
