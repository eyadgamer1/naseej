import { useEffect, useState } from "react";
import { get, type Thread } from "../api.ts";
import { KnotMark } from "../cloth/Cloth.tsx";
import { useStore } from "../store.tsx";
import { about, clock, list, plural } from "../words.ts";
import { ThreadPanel } from "./ThreadPanel.tsx";

export function ThreadsPlace({ id, go }: { id?: string; go: (h: string) => void }) {
  const { version, now } = useStore();
  const [all, setAll] = useState<Thread[] | null>(null);
  const [tests, setTests] = useState(false);
  const [older, setOlder] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => { get<Thread[]>(`/threads?hours=24${now ? `&now=${now}` : ""}`).then((v) => { setAll(v); setError(""); }, (e) => setError(e.message)); }, [version, now]);
  if (error) return <main><p role="alert">{error}</p></main>;
  if (!all) return <main><p>Reading the records.</p></main>;
  const shown = all.filter((t) => tests || !t.canary), hidden = all.length - shown.length;
  const selected = id ?? shown[0]?.id;
  return (
    <main className={"threads-place" + (id ? " selected" : "")}>
      <section className="spool" aria-label="Threads">
        <p className="intro">Alerts grouped by activity</p>
        <h1>{all.some((t) => !t.canary) ? plural(all.filter((t) => !t.canary).length, "alert group") + " in the last 24 hours" : "No alerts in the last 24 hours"}</h1>
        {!shown.length && <p>Quiet does not always mean safe. <button className="link" onClick={() => go("/")}>Check the Status page</button> to see where this silence is proven.</p>}
        <ul>{shown.filter((t, i) => older || i < 8 || t.id === id).map((t) => (
          <li key={t.id}><button aria-current={t.id === selected || undefined} onClick={() => go(`/threads/${t.id}`)}>
            <KnotMark severity={t.severity} loose={t.escaped} test={!!t.canary} />
            <span><strong>{about(t)}</strong><span className="quiet">{t.title}</span><span className="quiet">{clock(t.end)}, {t.actor_name} to {list(t.target_names.slice(0, 2)) || "an unnamed target"}{t.target_names.length > 2 && ` and ${t.target_names.length - 2} more`}, {plural(t.alerts.length, "alert")}{t.canary && ". Our own test"}</span></span>
          </button></li>))}</ul>
        {shown.length > 8 && <button className="plain" onClick={() => setOlder(!older)}>{older ? "Show the newest 8 only" : `Show ${shown.length - 8} older`}</button>}
        {(hidden > 0 || tests) && <button className="plain" onClick={() => { if (tests && all.some((t) => t.id === id && t.canary)) go("/threads"); setTests(!tests); }}>{tests ? "Show real alerts only" : `Also show ${`${hidden} of our own tests`}`}</button>}
      </section>
      <section className="pulled" aria-label="The chosen thread">
        {id && <button className="plain back-groups" onClick={() => go("/threads")}>Back to alert groups</button>}
        {selected && <ThreadPanel key={selected} id={selected} />}
      </section>
    </main>);
}
